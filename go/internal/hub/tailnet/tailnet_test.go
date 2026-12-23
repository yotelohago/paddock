package tailnet

import (
	"os"
	"testing"

	"tailscale.com/envknob"
)

// The hub's tsnet node never uploads logs to Tailscale: no-logs is set for
// the process before the node is made (Start creates it with newServer).
func TestNodeTurnsOffLogUploads(t *testing.T) {
	t.Setenv("TS_NO_LOGS_NO_SUPPORT", "")
	envknob.Setenv("TS_NO_LOGS_NO_SUPPORT", "")
	if envknob.NoLogsNoSupport() {
		t.Fatal("no-logs set before the node exists")
	}
	n := &Node{Dir: t.TempDir(), Hostname: "paddock-hub", Port: "8443"}
	if s := n.newServer(); s == nil || s.Dir != n.Dir {
		t.Fatalf("server %+v", s)
	}
	if !envknob.NoLogsNoSupport() || os.Getenv("TS_NO_LOGS_NO_SUPPORT") != "true" {
		t.Fatal("the tsnet node would upload logs to log.tailscale.com")
	}
}
