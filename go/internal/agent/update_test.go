//go:build !readonly && !windows

package agent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// tarGz builds a release-style archive whose "paddock" is a script that
// prints "paddock <version>" (the agent runs `paddock version` before swapping).
func tarGz(t *testing.T, version string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(name, body string) {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	add("LICENSE", "license\n")
	add("paddock", "#!/bin/sh\necho paddock "+version+"\n")
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

type updateEnv struct {
	a       *Agent
	s       *signer
	p       *power
	target  string
	hits    *atomic.Int32
	files   map[string][]byte
	srvBase string
}

// newUpdateEnv: an agent "installed" as a tarball at a temp path, version
// 0.4.0, downloading from a local HTTPS server (the only prefix it allows).
func newUpdateEnv(t *testing.T) *updateEnv {
	e := &updateEnv{s: newSigner(), hits: &atomic.Int32{}, files: map[string][]byte{}}
	e.a, e.p = testAgent(t, e.s, nil)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.hits.Add(1)
		b, ok := e.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	e.srvBase = srv.URL
	e.target = filepath.Join(t.TempDir(), "paddock")
	os.WriteFile(e.target, []byte("old binary"), 0o755)

	saved := []any{updatePrefix, updateRoots, Version, installedOS, maxUpdateBytes}
	savedInstall, savedTarget := currentInstall, updateTarget
	t.Cleanup(func() {
		updatePrefix, updateRoots, Version, installedOS, maxUpdateBytes = saved[0].(string), saved[1].(*x509.CertPool), saved[2].(string), saved[3].(string), saved[4].(int64)
		currentInstall, updateTarget = savedInstall, savedTarget
	})
	updatePrefix, updateRoots, Version, installedOS = srv.URL+"/download/", pool, "0.4.0", "linux"
	e.setInstall(protocol.AgentInstall{Kind: protocol.InstallTarball, ArtifactArch: "amd64", Capabilities: []string{protocol.KindUpdateAgent}, Updatable: true})
	updateTarget = func(string) (string, error) { return e.target, nil }
	return e
}

func (e *updateEnv) setInstall(in protocol.AgentInstall) {
	currentInstall = func() protocol.AgentInstall { return in }
}

// serve publishes body as the release artifact for version; returns its args.
func (e *updateEnv) serve(version string, body []byte) protocol.UpdateAgentArgs {
	art := "paddock_" + strings.TrimPrefix(version, "v") + "_linux_amd64.tar.gz"
	e.files["/download/"+version+"/"+art] = body
	sum := sha256.Sum256(body)
	return protocol.UpdateAgentArgs{Version: version, Artifact: art, SHA256: hex.EncodeToString(sum[:]), URL: updatePrefix + version + "/" + art}
}

func (e *updateEnv) run(t *testing.T, id string, args any) protocol.CommandResult {
	t.Helper()
	run(e.a, e.s, batch(id, protocol.KindUpdateAgent, args, "root", 60))
	return waitResult(t, e.a, id)
}

func (e *updateEnv) unchanged(t *testing.T) {
	t.Helper()
	if b, _ := os.ReadFile(e.target); string(b) != "old binary" {
		t.Fatalf("binary changed: %q", b)
	}
	if _, err := os.Stat(updateDir(e.a.Paths)); !os.IsNotExist(err) {
		t.Fatalf("update folder left behind: %v", err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(e.target), newBinaryName)); !os.IsNotExist(err) {
		t.Fatal("new binary left behind")
	}
}

func TestUpdateAgentTarball(t *testing.T) {
	e := newUpdateEnv(t)
	args := e.serve("v0.5.0", tarGz(t, "0.5.0"))
	res := e.run(t, "U1", args)
	if res.Status != protocol.CmdSucceeded {
		t.Fatalf("%+v %s", res, output(e.a, "U1", "stdout"))
	}
	out := output(e.a, "U1", "stdout")
	if !strings.Contains(out, "verified "+args.Artifact) || !strings.Contains(out, "restarting the agent") {
		t.Fatalf("output %q", out)
	}
	if b, _ := os.ReadFile(e.target); !strings.Contains(string(b), "echo paddock 0.5.0") {
		t.Fatalf("not replaced: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(filepath.Dir(e.target), "paddock.previous")); string(b) != "old binary" {
		t.Fatalf("previous: %q", b)
	}
	if st, _ := os.Stat(e.target); st.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", st.Mode())
	}
	if _, err := os.Stat(updateDir(e.a.Paths)); !os.IsNotExist(err) {
		t.Fatal("download left behind")
	}
	waitFor(t, func() bool { e.p.mu.Lock(); defer e.p.mu.Unlock(); return e.p.restart == 1 })
}

func TestUpdateAgentRefusals(t *testing.T) {
	e := newUpdateEnv(t)
	good := e.serve("v0.5.0", tarGz(t, "0.5.0"))
	with := func(mod func(*protocol.UpdateAgentArgs)) protocol.UpdateAgentArgs { a := good; mod(&a); return a }
	deb := with(func(a *protocol.UpdateAgentArgs) {
		a.Artifact = "paddock_0.5.0_amd64.deb"
		a.URL = updatePrefix + "v0.5.0/" + a.Artifact
	})
	cases := []struct {
		name string
		args any
		want string
	}{
		{"same version", e.serve("v0.4.0", tarGz(t, "0.4.0")), "already running"},
		{"downgrade", e.serve("v0.3.9", tarGz(t, "0.3.9")), "refusing to downgrade"},
		{"pre-release of the same version", e.serve("v0.4.0-rc.1", tarGz(t, "0.4.0-rc.1")), "refusing to downgrade"},
		{"other host", with(func(a *protocol.UpdateAgentArgs) {
			a.URL = "https://example.com/download/v0.5.0/" + a.Artifact
		}), "args.url must be"},
		{"GitHub, but not this build's prefix", with(func(a *protocol.UpdateAgentArgs) {
			a.URL = protocol.ReleaseDownloadPrefix + "v0.5.0/" + a.Artifact
		}), "args.url must be"},
		{"bad hash", with(func(a *protocol.UpdateAgentArgs) { a.SHA256 = "abc" }), "args.sha256"},
		{"wrong artifact for this install", deb, "updates from paddock_0.5.0_linux_amd64.tar.gz"},
		{"unknown field", map[string]any{"version": good.Version, "url": good.URL, "sha256": good.SHA256, "artifact": good.Artifact, "force": true}, "unknown field"},
	}
	for i, c := range cases {
		e.hits.Store(0)
		id := "R" + string(rune('A'+i))
		res := e.run(t, id, c.args)
		if res.Status != protocol.CmdFailed || res.Error == nil || !strings.Contains(*res.Error, c.want) {
			t.Errorf("%s: %+v %v", c.name, res, res.Error)
		}
		if e.hits.Load() != 0 {
			t.Errorf("%s: downloaded before refusing", c.name)
		}
		e.unchanged(t)
	}
}

func TestUpdateAgentRefusesInstallKinds(t *testing.T) {
	e := newUpdateEnv(t)
	args := e.serve("v0.5.0", tarGz(t, "0.5.0"))
	for i, in := range []protocol.AgentInstall{
		classifyInstall(installFacts{GOOS: "linux", GOARCH: "amd64", Version: "0.4.0", Exe: linuxPackageBin, PackageOwner: "deb", RepoManager: "apt"}),
		classifyInstall(installFacts{GOOS: "linux", GOARCH: "amd64", Version: "0.4.0", Container: true, BinaryReadOnly: true, Exe: "/usr/local/bin/paddock"}),
		classifyInstall(installFacts{GOOS: "linux", GOARCH: "amd64", Version: "0.2.0-dev", Exe: "/usr/local/bin/paddock"}),
		classifyInstall(installFacts{GOOS: "linux", GOARCH: "amd64", Version: "0.4.0", ReadOnly: true}),
	} {
		e.setInstall(in)
		e.hits.Store(0)
		id := "K" + string(rune('A'+i))
		res := e.run(t, id, args)
		if res.Status != protocol.CmdFailed || res.Error == nil || !strings.Contains(*res.Error, "can't update itself: "+in.Reason) {
			t.Errorf("%s: %+v %v", in.Kind, res, res.Error)
		}
		if e.hits.Load() != 0 {
			t.Errorf("%s: downloaded", in.Kind)
		}
		e.unchanged(t)
	}
}

func TestUpdateAgentHashMismatchInstallsNothing(t *testing.T) {
	e := newUpdateEnv(t)
	args := e.serve("v0.5.0", tarGz(t, "0.5.0"))
	e.files["/download/v0.5.0/"+args.Artifact] = tarGz(t, "6.6.6") // swapped on the server
	res := e.run(t, "H1", args)
	if res.Status != protocol.CmdFailed || !strings.Contains(*res.Error, "SHA-256 mismatch") || e.hits.Load() != 1 {
		t.Fatalf("%+v %v", res, res.Error)
	}
	e.unchanged(t)
	time.Sleep(700 * time.Millisecond)
	if e.p.restart != 0 {
		t.Fatal("restarted")
	}
}

func TestUpdateAgentChecksTheNewBinary(t *testing.T) {
	e := newUpdateEnv(t)
	// The signed hash matches, but the binary inside says it's another version.
	res := e.run(t, "V1", e.serve("v0.5.0", tarGz(t, "0.9.9")))
	if res.Status != protocol.CmdFailed || !strings.Contains(*res.Error, "reports") {
		t.Fatalf("%+v %v", res, res.Error)
	}
	e.unchanged(t)
}

func TestUpdateAgentSizeCap(t *testing.T) {
	e := newUpdateEnv(t)
	maxUpdateBytes = 64
	res := e.run(t, "S1", e.serve("v0.5.0", tarGz(t, "0.5.0")))
	if res.Status != protocol.CmdFailed || !strings.Contains(*res.Error, "allowed") {
		t.Fatalf("%+v %v", res, res.Error)
	}
	e.unchanged(t)
}

func TestCleanupUpdatesKeepsLogs(t *testing.T) {
	p := DefaultPaths(t.TempDir())
	dir := updateDir(p)
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "paddock_0.5.0_amd64.deb"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(dir, "install.log"), []byte("x"), 0o600)
	cleanupUpdates(p)
	if _, err := os.Stat(filepath.Join(dir, "paddock_0.5.0_amd64.deb")); !os.IsNotExist(err) {
		t.Fatal("package kept")
	}
	if _, err := os.Stat(filepath.Join(dir, "install.log")); err != nil {
		t.Fatal("log removed")
	}
}

func TestPackageArgv(t *testing.T) {
	for kind, want := range map[string]string{
		protocol.InstallDeb: "dpkg -i /x/p.deb",
		protocol.InstallRPM: "rpm -U /x/p.deb",
		protocol.InstallAPK: "apk add --allow-untrusted --no-interactive /x/p.deb",
	} {
		if got := strings.Join(packageArgv(kind, "/x/p.deb"), " "); got != want {
			t.Errorf("%s: %s", kind, got)
		}
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatal("timed out")
}
