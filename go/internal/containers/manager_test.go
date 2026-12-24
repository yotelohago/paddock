package containers

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// fakeEngine serves the testdata answers on a unix socket and records actions.
type fakeEngine struct {
	mu      sync.Mutex
	actions []string
	query   map[string]string
}

func startFake(t *testing.T, prefix string) (string, *fakeEngine) {
	t.Helper()
	dir, err := os.MkdirTemp("", "pdkct")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "e.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeEngine{query: map[string]string{}}
	mux := http.NewServeMux()
	file := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			b, _ := os.ReadFile(filepath.Join("testdata", prefix+name))
			w.Write(b)
		}
	}
	mux.HandleFunc("GET /_ping", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("OK")) })
	mux.HandleFunc("GET /version", file("_version.json"))
	mux.HandleFunc("GET /containers/json", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.query["filters"] = r.URL.Query().Get("filters")
		f.mu.Unlock()
		file("_containers.json")(w, r)
	})
	mux.HandleFunc("GET /images/json", file("_images.json"))
	mux.HandleFunc("GET /volumes", file("_volumes.json"))
	mux.HandleFunc("GET /containers/{id}/json", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") == "missing" {
			w.WriteHeader(404)
			w.Write([]byte(`{"message":"No such container: missing"}`))
			return
		}
		b, _ := os.ReadFile("testdata/docker_inspect.json")
		w.Write(b)
	})
	mux.HandleFunc("GET /containers/{id}/stats", func(w http.ResponseWriter, r *http.Request) {
		b, _ := os.ReadFile("testdata/docker_stats.json")
		w.Write(b)
	})
	mux.HandleFunc("GET /containers/{id}/logs", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.query["since"], f.query["tail"] = r.URL.Query().Get("since"), r.URL.Query().Get("tail")
		f.mu.Unlock()
		b, _ := os.ReadFile("testdata/docker_logs.bin")
		w.Write(b)
	})
	record := func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.actions = append(f.actions, r.Method+" "+r.URL.Path+" "+r.URL.RawQuery)
		f.mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/images/create") {
			w.Write([]byte(`{"status":"Pulling from library/alpine","id":"3.21"}` + "\n" + `{"status":"Downloading","id":"abc","progress":"[=> ]"}` + "\n" +
				`{"status":"Downloading","id":"abc","progress":"[==> ]"}` + "\n" + `{"status":"Pull complete","id":"abc"}` + "\n"))
			return
		}
		if strings.Contains(r.URL.Path, "nope") {
			w.WriteHeader(404)
			w.Write([]byte(`{"message":"No such image: nope:1"}`))
			return
		}
		w.WriteHeader(204)
	}
	mux.HandleFunc("POST /", record)
	mux.HandleFunc("DELETE /", record)
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return sock, f
}

func TestManagerOverviewLogsAndActions(t *testing.T) {
	dsock, d := startFake(t, "docker")
	psock, _ := startFake(t, "podman")
	m := NewManager(nil)
	m.GOOS = "test"
	var looked []string
	m.LookPath = func(u, n string) (string, error) {
		looked = append(looked, u+":"+n)
		if n == "docker" {
			return "/usr/bin/docker", nil
		}
		return "", errors.New("not found")
	}
	// docker: root's engine; podman@alex: alex's (their socket).
	m.Owner = func(sock string) (string, error) {
		if sock == psock {
			return "alex", nil
		}
		return "", nil
	}
	m.pluginPaths = func(string, string) []string { return nil }
	m.sockets = []candidate{{path: dsock}, {path: psock, user: "alex", rootless: true}, {path: dsock}}
	ctx := context.Background()

	inv := m.Inventory(ctx)
	if len(inv) != 2 || inv[0].ID != "docker" || inv[1].ID != "podman@alex" || inv[1].Kind != "podman" || !inv[1].Rootless || inv[0].Running != 3 || inv[0].Images != 3 {
		t.Fatalf("inventory (duplicate socket once): %+v", inv)
	}

	ov := m.Overview(ctx, protocol.ContainerRequest{RequestID: "r1", Op: "overview", Stats: true})
	if ov.Error != "" || len(ov.Engines) != 2 || len(ov.ComposeProjects) != 1 || len(ov.Volumes) == 0 || ov.SampledAt.IsZero() {
		t.Fatalf("%+v", ov)
	}
	for _, c := range ov.Containers {
		if c.StartedAt == nil || c.RestartPolicy == "" || (c.State == "running" && c.Stats == nil) {
			t.Fatalf("enriched: %+v", c)
		}
	}
	one := m.Overview(ctx, protocol.ContainerRequest{RequestID: "r2", Op: "overview", Engine: "podman@alex"})
	if len(one.Engines) != 1 || one.Containers[0].Engine != "podman@alex" || one.Containers[0].Stats != nil {
		t.Fatalf("%+v", one)
	}
	if none := m.Overview(ctx, protocol.ContainerRequest{RequestID: "r3", Engine: "podman"}); none.Error == "" {
		t.Fatal("unknown engine")
	}

	since := time.Date(2026, 12, 20, 16, 53, 44, 312488135, time.UTC)
	lg := m.Logs(ctx, protocol.ContainerRequest{RequestID: "l1", Op: "logs", Engine: "docker", Container: "shop-web-1", Tail: 50, Since: &since})
	if lg.Error != "" || lg.Logs == nil || len(lg.Logs.Lines) != 2 || d.query["since"] != "1797785624.312488135" || d.query["tail"] != "50" {
		t.Fatalf("%+v %v", lg, d.query)
	}
	if lg := m.Logs(ctx, protocol.ContainerRequest{Engine: "docker", Container: "missing"}); !strings.Contains(lg.Error, "no such container") {
		t.Fatalf("%+v", lg)
	}
	if lg := m.Logs(ctx, protocol.ContainerRequest{Engine: "docker", Container: "-x"}); lg.Error == "" {
		t.Fatal("bad ref")
	}

	var runAs string
	run := func(args string) (string, error) {
		p, err := m.Plan(ctx, json.RawMessage(args))
		if err != nil {
			return "", err
		}
		runAs = p.RunAs
		if p.API == nil {
			return strings.Join(p.Argv, " ") + " | " + strings.Join(p.Env, " "), nil
		}
		var out strings.Builder
		err = p.API(ctx, func(s string) { out.WriteString(s) })
		return out.String(), err
	}
	for _, c := range []string{
		`{"engine":"docker","action":"start","container":"shop-web-1"}`,
		`{"engine":"docker","action":"stop","container":"shop-web-1"}`,
		`{"engine":"docker","action":"restart","container":"shop-web-1"}`,
		`{"engine":"docker","action":"kill","container":"shop-web-1"}`,
		`{"engine":"docker","action":"remove","container":"shop-web-1","force":true}`,
		`{"engine":"docker","action":"imageRemove","image":"busybox:stable"}`,
	} {
		if _, err := run(c); err != nil {
			t.Fatalf("%s: %v", c, err)
		}
	}
	out, err := run(`{"engine":"docker","action":"imagePull","image":"alpine"}`)
	if err != nil || strings.Count(out, "Downloading") != 1 || !strings.Contains(out, "Pull complete") {
		t.Fatalf("pull: %v %q", err, out)
	}
	if _, err := run(`{"engine":"docker","action":"imageRemove","image":"nope:1"}`); err == nil || !strings.Contains(err.Error(), "No such image") {
		t.Fatalf("engine error: %v", err)
	}
	want := []string{"POST /containers/shop-web-1/start ", "POST /containers/shop-web-1/stop t=10", "POST /containers/shop-web-1/restart t=10",
		"POST /containers/shop-web-1/kill ", "DELETE /containers/shop-web-1 force=true", "DELETE /images/busybox:stable ",
		"POST /images/create fromImage=alpine&tag=latest"}
	for i, w := range want {
		if d.actions[i] != w {
			t.Fatalf("action %d: %q want %q", i, d.actions[i], w)
		}
	}

	// Run: docker's CLI against the engine's socket, argv only, as the
	// engine's owner (a user's CLI never runs as root).
	looked = nil
	out, err = run(`{"engine":"podman@alex","action":"run","run":{"image":"nginx:1.27","name":"web","ports":["8080:80"]}}`)
	if err != nil || out != "docker -H unix://"+psock+" run -d --name web -p 8080:80 nginx:1.27 | " || runAs != "alex" {
		t.Fatalf("run: %v %q as %q", err, out, runAs)
	}
	for _, l := range looked {
		if !strings.HasPrefix(l, "alex:") {
			t.Fatalf("looked up %s for alex's engine", l)
		}
	}
	if _, err := run(`{"engine":"docker","action":"run","run":{"image":"nginx:1.27"}}`); err != nil || runAs != "" {
		t.Fatalf("root's engine: %v as %q", err, runAs)
	}
	// Compose: the project's directory (from its labels) is gone in this test.
	// (On Windows the label's Unix path isn't absolute: refused before the stat.)
	if _, err := run(`{"engine":"docker","action":"composeUp","project":"shop"}`); err == nil ||
		!(strings.Contains(err.Error(), "isn't there anymore") || runtime.GOOS == "windows" && strings.Contains(err.Error(), "doesn't say where it lives")) {
		t.Fatalf("compose: %v", err)
	}
	if !strings.Contains(d.query["filters"], "com.docker.compose.project=shop") {
		t.Fatalf("filters: %q", d.query["filters"])
	}
	if _, err := run(`{"engine":"docker","action":"composeUp","project":"other"}`); err == nil {
		t.Fatal("unknown project")
	}
	if _, err := run(`{"engine":"podman","action":"start","container":"x"}`); err == nil {
		t.Fatal("unknown engine")
	}
}

func TestComposePlan(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "compose.yaml")
	os.WriteFile(f, []byte("services: {}\n"), 0o644)
	m := NewManager(nil)
	m.GOOS = "test"
	m.LookPath = func(u, n string) (string, error) {
		if n == "docker-compose" {
			return "/usr/bin/docker-compose", nil
		}
		return "", errors.New("no")
	}
	// alex's engine: compose runs as alex, on alex's files.
	e := Engine{Socket: "/run/user/501/podman/podman.sock", Owner: "alex"}
	project := protocol.ComposeProject{Name: "shop", WorkingDir: dir, ConfigFiles: []string{f}}
	p, err := m.composePlan(e, project, protocol.ContainerComposeUp)
	if err != nil || strings.Join(p.Argv, " ") != "docker-compose -p shop --project-directory "+dir+" -f "+f+" up -d" ||
		p.Env[0] != "DOCKER_HOST=unix:///run/user/501/podman/podman.sock" || p.RunAs != "alex" {
		t.Fatalf("%v %+v", err, p)
	}
	m.LookPath = func(string, string) (string, error) { return "", errors.New("no") }
	if _, err := m.composePlan(e, protocol.ComposeProject{Name: "shop", WorkingDir: dir}, protocol.ContainerComposeDown); err == nil {
		t.Fatal("no tool")
	}
}

// Root's engine: compose runs as root, so only on a project (directory and
// every compose file) only root can change.
func TestComposePlanRootEngineNeedsRootOwnedProject(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "compose.yaml")
	os.WriteFile(f, []byte("services: {}\n"), 0o644)
	m := NewManager(nil)
	m.GOOS = "test"
	m.LookPath = func(u, n string) (string, error) {
		if u != "" {
			t.Fatalf("looked up %s as %s for root's engine", n, u)
		}
		if n == "docker-compose" {
			return "/usr/bin/docker-compose", nil
		}
		return "", errors.New("no")
	}
	m.pluginPaths = func(string, string) []string { return nil }
	e := Engine{Socket: "/run/podman/podman.sock"}
	project := protocol.ComposeProject{Name: "shop", WorkingDir: dir, ConfigFiles: []string{f}}
	userOwned := map[string]bool{}
	m.RootOwned = func(p string) error {
		if userOwned[p] {
			return errors.New(p + " is owned by alex, not root")
		}
		return nil
	}
	for _, p := range []string{dir, f} {
		userOwned = map[string]bool{p: true}
		if _, err := m.composePlan(e, project, protocol.ContainerComposeUp); err == nil || !strings.Contains(err.Error(), "owned by alex") {
			t.Fatalf("%s not root's: %v", p, err)
		}
	}
	userOwned = nil
	if p, err := m.composePlan(e, project, protocol.ContainerComposeUp); err != nil || p.RunAs != "" {
		t.Fatalf("root's project: %v %+v", err, p)
	}
	// A compose plugin root would pick that a user can change: no compose as root.
	plugin := filepath.Join(t.TempDir(), "docker-compose")
	os.WriteFile(plugin, []byte("x"), 0o755)
	m.pluginPaths = func(string, string) []string { return []string{plugin} }
	m.LookPath = func(u, n string) (string, error) { return "/usr/bin/" + n, nil }
	m.RootExecutable = func(p string) error { return errors.New("its group can write to " + p) }
	if _, err := m.composePlan(e, project, protocol.ContainerComposeUp); err == nil || !strings.Contains(err.Error(), "isn't safe to run as root") {
		t.Fatalf("plugin: %v", err)
	}
	m.RootExecutable = func(string) error { return nil }
	if p, err := m.composePlan(e, project, protocol.ContainerComposeUp); err != nil || p.Argv[0] != "docker" {
		t.Fatalf("root's plugin: %v %+v", err, p)
	}
}
