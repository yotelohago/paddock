package platform

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The real logind inhibitor, on a lab VM (needs systemd-logind):
//
//	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c -o /tmp/platform.test ./internal/platform
//	limactl copy /tmp/platform.test paddock-debian:/tmp/ && limactl shell paddock-debian sudo PADDOCK_REAL_NOSLEEP=1 /tmp/platform.test -test.run RealNoSleep -test.v
func TestRealNoSleepInhibitor(t *testing.T) {
	if os.Getenv("PADDOCK_REAL_NOSLEEP") != "1" {
		t.Skip("set PADDOCK_REAL_NOSLEEP=1 on a systemd machine")
	}
	ok, reason, opts := NoSleepSupport()
	if !ok {
		t.Skipf("unsupported here (expected without logind, e.g. Alpine): %s", reason)
	}
	t.Logf("options %v", opts)
	list := func() string {
		out, err := exec.Command("systemd-inhibit", "--list", "--no-pager").CombinedOutput()
		if err != nil {
			t.Fatalf("systemd-inhibit: %v %s", err, out)
		}
		return string(out)
	}
	// The agent's own "report sleep" delay lock may be listed; No Sleep is the idle block.
	held := func(l string) bool {
		for _, line := range strings.Split(l, "\n") {
			if strings.HasPrefix(line, "Paddock") && strings.Contains(line, "idle") && strings.Contains(line, "sleep") && strings.HasSuffix(strings.TrimSpace(line), "block") {
				return true
			}
		}
		return false
	}
	if held(list()) {
		t.Fatal("a No Sleep inhibitor is already held")
	}
	h, err := HoldAwake(false, true)
	if err != nil {
		t.Fatal(err)
	}
	l := list()
	t.Log(l)
	if !held(l) || !strings.Contains(l, "handle-lid-switch") {
		t.Fatal("inhibitor not listed")
	}
	h.Release()
	h.Release()
	if held(list()) {
		t.Fatal("inhibitor still held after Release")
	}
	m, idle, _ := SleepSettings(t.Context())
	if m != nil {
		t.Logf("sleepAfter %d min, idleAction %q", *m, idle)
	}
}
