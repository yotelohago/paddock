//go:build linux && !readonly

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// TestRealPackageUpdateWithoutInit installs a real package the way updateAgent
// does inside a container with no service manager (a plain `docker run`, a dev
// container): the package installs in the foreground and the agent restarts
// itself. Run as root in a throwaway container only (it installs the package):
//
//	PADDOCK_REAL_PKG=/path/paddock_0.6.2_arm64.deb PADDOCK_REAL_PKG_VERSION=0.6.2 go test -run TestRealPackageUpdateWithoutInit
func TestRealPackageUpdateWithoutInit(t *testing.T) {
	file, version := os.Getenv("PADDOCK_REAL_PKG"), os.Getenv("PADDOCK_REAL_PKG_VERSION")
	if file == "" || version == "" {
		t.Skip("set PADDOCK_REAL_PKG and PADDOCK_REAL_PKG_VERSION (in a throwaway container, as root)")
	}
	if systemd() || openrc() {
		t.Skip("a service manager is running: this test is for systems without one")
	}
	kind := map[string]string{".deb": protocol.InstallDeb, ".rpm": protocol.InstallRPM, ".apk": protocol.InstallAPK}[file[strings.LastIndex(file, "."):]]
	if kind == "" {
		t.Fatalf("%s: not a deb, rpm or apk", file)
	}
	body, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	e := newUpdateEnv(t)
	arch := artifactArch("linux", runtime.GOARCH)
	art, _, _ := protocol.AgentArtifact("v"+version, protocol.OSLinux, kind, arch)
	e.files["/download/v"+version+"/"+art] = body
	sum := sha256.Sum256(body)
	e.setInstall(protocol.AgentInstall{Kind: kind, ArtifactArch: arch, Capabilities: []string{protocol.KindUpdateAgent}, Updatable: true, Container: true})

	res := e.run(t, "REAL1", protocol.UpdateAgentArgs{Version: "v" + version, Artifact: art, SHA256: hex.EncodeToString(sum[:]), URL: updatePrefix + "v" + version + "/" + art})
	if res.Status != protocol.CmdSucceeded {
		t.Fatalf("update: %+v %v", res, res.Error)
	}
	out, err := exec.Command(linuxPackageBin, "version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), version) {
		t.Fatalf("installed binary: %s %v", out, err)
	}
	// The agent restarts itself once the result is reported.
	deadline := time.Now().Add(10 * time.Second)
	for {
		e.p.mu.Lock()
		n := e.p.restart
		e.p.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent didn't restart itself")
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("installed %s with the package manager and restarted: %s", art, strings.TrimSpace(string(out)))
}
