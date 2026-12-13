package settings

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// A settings file saved before the retention settings existed keeps its
// values; retention reads as 0 (keep everything).
func TestOldSettingsFileKeepsItsValues(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "hub-settings.json"), []byte(`{"unresponsiveAfterSec":60,"offlineAfterSec":300,"disconnectGraceSec":5}`), 0o600)
	s, err := Open(dir, protocol.DefaultHubSettings(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if g := s.Get(); g.UnresponsiveAfterSec != 60 || g.OfflineAfterSec != 300 || g.CommandRetentionDays != 0 || g.AuditRetentionDays != 0 {
		t.Fatalf("%+v", g)
	}
}
