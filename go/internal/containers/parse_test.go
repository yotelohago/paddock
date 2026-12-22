package containers

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func td(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseVersion(t *testing.T) {
	k, v, api, err := ParseVersion(td(t, "docker_version.json"))
	if err != nil || k != "docker" || v == "" || api == "" {
		t.Fatalf("docker: %s %s %s %v", k, v, api, err)
	}
	k, v, _, err = ParseVersion(td(t, "podman_version.json"))
	if err != nil || k != "podman" || v != "6.2.1" {
		t.Fatalf("podman: %s %s %v", k, v, err)
	}
}

func TestParseDockerContainersComposeImagesVolumes(t *testing.T) {
	b := td(t, "docker_containers.json")
	cs, err := ParseContainers("docker", b)
	if err != nil {
		t.Fatal(err)
	}
	var web *protocol.Container
	for i := range cs {
		if cs[i].Name == "shop-web-1" {
			web = &cs[i]
		}
	}
	if web == nil {
		t.Fatalf("no web: %+v", cs)
	}
	if web.State != "running" || web.ComposeProject != "shop" || web.ComposeService != "web" || web.Image != "alpine:3.21" {
		t.Fatalf("web: %+v", web)
	}
	if len(web.Ports) != 1 || web.Ports[0].PublicPort != 18080 || web.Ports[0].PrivatePort != 80 || web.Ports[0].Protocol != "tcp" {
		t.Fatalf("ports (one per family pair): %+v", web.Ports)
	}
	if len(web.Volumes) != 1 || web.Volumes[0] != "shop_data" {
		t.Fatalf("volumes: %v", web.Volumes)
	}
	ps := ComposeProjects("docker", cs, ContainerLabels(b))
	if len(ps) != 1 || ps[0].Name != "shop" || ps[0].WorkingDir != "/tmp/shop" || len(ps[0].ConfigFiles) != 1 ||
		ps[0].ConfigFiles[0] != "/tmp/shop/compose.yaml" || len(ps[0].Services) != 2 || ps[0].Status != "running" || ps[0].Total != 2 {
		t.Fatalf("compose: %+v", ps)
	}
	ims, err := ParseImages("docker", td(t, "docker_images.json"), cs)
	if err != nil || len(ims) != 3 {
		t.Fatalf("images: %v %+v", err, ims)
	}
	for _, im := range ims {
		if im.Tags[0] == "alpine:3.21" && im.Containers < 2 {
			t.Fatalf("alpine in use by the compose containers: %+v", im)
		}
		if im.Tags[0] == "busybox:stable" && im.Containers != 0 {
			t.Fatalf("busybox unused: %+v", im)
		}
	}
	vs, err := ParseVolumes("docker", td(t, "docker_volumes.json"), cs)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range vs {
		if v.Name == "shop_data" {
			found = v.ComposeProject == "shop" && v.Containers == 1 && v.CreatedAt != nil
		}
	}
	if !found {
		t.Fatalf("volumes: %+v", vs)
	}
	var e protocol.ContainerEngine
	Counts(&e, cs)
	if e.Running != len(cs) || e.Stopped != 0 {
		t.Fatalf("counts %+v", e)
	}
}

func TestParsePodman(t *testing.T) {
	cs, err := ParseContainers("podman", td(t, "podman_containers.json"))
	if err != nil || len(cs) == 0 {
		t.Fatalf("%v %v", err, cs)
	}
	if cs[0].Engine != "podman" || cs[0].State != "running" || cs[0].Name == "" || cs[0].CreatedAt.IsZero() {
		t.Fatalf("%+v", cs[0])
	}
	ims, err := ParseImages("podman", td(t, "podman_images.json"), cs)
	if err != nil || len(ims) == 0 || ims[0].Containers == 0 && len(cs) > 0 && ims[0].ID == cs[0].ImageID {
		t.Fatalf("%v %+v", err, ims)
	}
	if _, err := ParseVolumes("podman", td(t, "podman_volumes.json"), cs); err != nil {
		t.Fatal(err)
	}
	st, err := ParseStats(td(t, "podman_stats.json"))
	if err != nil || st.MemBytes == 0 || st.NetRxBytes == 0 || st.MemLimitBytes == 0 {
		t.Fatalf("%v %+v", err, st)
	}
}

func TestParseInspectAndStats(t *testing.T) {
	in, err := ParseInspect(td(t, "docker_inspect.json"))
	if err != nil || in.StartedAt == nil || in.FinishedAt != nil || in.ExitCode != nil || in.RestartPolicy != "no" || in.Tty {
		t.Fatalf("%v %+v", err, in)
	}
	st, err := ParseStats(td(t, "docker_stats.json"))
	if err != nil || st.MemBytes == 0 || st.MemBytes >= 774144 || st.NetRxBytes != 960 || st.NetTxBytes != 126 || st.PIDs != 2 {
		t.Fatalf("%v %+v", err, st)
	}
	busy := []byte(`{"cpu_stats":{"cpu_usage":{"total_usage":2000000000},"system_cpu_usage":12000000000,"online_cpus":4},
		"precpu_stats":{"cpu_usage":{"total_usage":1500000000},"system_cpu_usage":8000000000},"memory_stats":{"usage":100,"limit":9223372036854771712}}`)
	st, _ = ParseStats(busy)
	if st.CPUPercent != 50 || st.MemLimitBytes != 0 {
		t.Fatalf("busy: %+v", st) // 0.5 s of 4 s system time across 4 cpus = half a core
	}
	first := []byte(`{"cpu_stats":{"cpu_usage":{"total_usage":2000},"system_cpu_usage":12000,"online_cpus":4},"precpu_stats":{}}`)
	if st, _ := ParseStats(first); st.CPUPercent != 0 {
		t.Fatalf("no previous reading: %+v", st)
	}
}

func TestParseLogs(t *testing.T) {
	ls, trunc := ParseLogs(td(t, "docker_logs.bin"), false, nil)
	if trunc || len(ls) != 3 || ls[0].Text != "hello from web" || ls[0].Stream != "stdout" || ls[0].At == nil {
		t.Fatalf("%+v", ls)
	}
	after := *ls[1].At
	ls2, _ := ParseLogs(td(t, "docker_logs.bin"), false, &after)
	if len(ls2) != 1 || !ls2[0].At.Equal(*ls[2].At) {
		t.Fatalf("since is inclusive: drop up to and including it: %+v", ls2)
	}
	// stderr frame and a line split over two frames; a TTY container's plain text.
	frame := func(stream byte, s string) []byte {
		n := len(s)
		return append([]byte{stream, 0, 0, 0, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}, s...)
	}
	raw := append(frame(2, "2026-12-20T16:53:44Z boom "), frame(2, "happened\n")...)
	raw = append(raw, frame(1, "2026-12-20T16:53:45Z ok\n")...)
	ls, _ = ParseLogs(raw, false, nil)
	if len(ls) != 2 || ls[0].Stream != "stderr" || ls[0].Text != "boom happened" || ls[1].Text != "ok" {
		t.Fatalf("frames: %+v", ls)
	}
	ls, _ = ParseLogs([]byte("2026-12-20T16:53:44Z \x1b[1mtty\x1b[0m\r\nno timestamp\n"), true, nil)
	if len(ls) != 2 || ls[0].Text != "\x1b[1mtty\x1b[0m" || ls[1].At != nil {
		t.Fatalf("tty: %+v", ls)
	}
	// Caps keep the newest lines.
	var many []byte
	for i := 0; i < protocol.MaxLogTail+10; i++ {
		many = append(many, frame(1, time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC).Format(time.RFC3339Nano)+" x\n")...)
	}
	ls, trunc = ParseLogs(many, false, nil)
	if !trunc || len(ls) != protocol.MaxLogTail || ls[len(ls)-1].At.Second() != (protocol.MaxLogTail+9)%60 {
		t.Fatalf("cap: %d %v", len(ls), trunc)
	}
}

func TestCandidatesAndIDs(t *testing.T) {
	glob := func(p string) ([]string, error) {
		switch p {
		case "/run/user/*/podman/podman.sock":
			return []string{"/run/user/1000/podman/podman.sock"}, nil
		case "/Users/*/.orbstack/run/docker.sock":
			return []string{"/Users/ana/.orbstack/run/docker.sock"}, nil
		}
		return nil, nil
	}
	l := candidates("linux", glob)
	if len(l) != 4 || !l[3].rootless || l[3].user == "" {
		t.Fatalf("%+v", l)
	}
	d := candidates("darwin", glob)
	if len(d) != 2 || d[1].user != "ana" || engineID("docker", d[1]) != "docker@ana.orbstack" {
		t.Fatalf("%+v", d)
	}
	if engineID("podman", candidate{user: "a b"}) != "podman@a_b" || !protocol.ValidEngineID(engineID("docker", candidate{user: ".x"})) {
		t.Fatal("ids")
	}
	if !hasTagOrDigest("alpine:3.21") || hasTagOrDigest("registry.example.com:5000/app") || !hasTagOrDigest("app@sha256:00") {
		t.Fatal("tags")
	}
}
