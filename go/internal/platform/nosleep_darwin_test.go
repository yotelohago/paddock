package platform

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The real power assertion (like caffeinate; no root, nothing persistent):
//
//	PADDOCK_REAL_NOSLEEP=1 go test ./internal/platform -run RealNoSleep -v
//
// Never the lid: that changes pmset settings.
func TestRealNoSleepAssertion(t *testing.T) {
	if os.Getenv("PADDOCK_REAL_NOSLEEP") != "1" {
		t.Skip("set PADDOCK_REAL_NOSLEEP=1")
	}
	held := func() bool {
		out, err := exec.Command("pmset", "-g", "assertions").CombinedOutput()
		if err != nil {
			t.Fatalf("pmset: %v", err)
		}
		return strings.Contains(string(out), "Paddock No Sleep")
	}
	if held() {
		t.Fatal("an assertion is already held")
	}
	h, err := HoldAwake(true, false)
	if err != nil {
		t.Fatal(err)
	}
	if !held() {
		t.Fatal("assertion not listed")
	}
	h.Release()
	h.Release()
	if held() {
		t.Fatal("assertion still held after Release")
	}
}
