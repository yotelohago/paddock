package tailnet

import (
	"bytes"
	"log/slog"
	"os"
	"strings"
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

// The login URL adds the hub to whoever's tailnet opens it first: never logged.
func TestLoginURLNotLogged(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	logState("needsLogin", "https://login.tailscale.com/a/0123456789ab", "")
	if strings.Contains(buf.String(), "login.tailscale.com") || buf.Len() == 0 {
		t.Fatalf("log: %q", buf.String())
	}
}
