package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	// Older config files without the new field still load with the default.
	os.WriteFile(path, []byte(`{"hubURL":"http://hub:8080","heartbeatIntervalSec":15,"inventoryIntervalSec":21600,"bufferMaxHours":24,"bufferMaxMB":10}`), 0o644)
	c, err := LoadConfig(path)
	if err != nil || c.ReconnectMaxSec != 60 || c.HubURL != "http://hub:8080" {
		t.Fatalf("%+v %v", c, err)
	}
	c.ReconnectMaxSec = 30
	if err := SaveConfig(path, c); err != nil {
		t.Fatal(err)
	}
	if c2, _ := LoadConfig(path); c2.ReconnectMaxSec != 30 {
		t.Fatalf("round trip: %+v", c2)
	}
	for _, bad := range []int{0, 4, 601} {
		c.ReconnectMaxSec = bad
		if c.Validate() == nil {
			t.Fatalf("reconnectMaxSec=%d accepted", bad)
		}
	}
}

func TestGeneratedMachineIDIsStable(t *testing.T) {
	p := DefaultPaths(t.TempDir())
	a, err := generatedMachineID(p)
	if err != nil || len(a) < 24 {
		t.Fatalf("%q %v", a, err)
	}
	if b, _ := generatedMachineID(p); b != a {
		t.Fatalf("not stable: %s vs %s", a, b)
	}
}
