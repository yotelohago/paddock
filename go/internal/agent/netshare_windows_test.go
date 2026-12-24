//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// A watched path on a network share is never looked up: LocalSystem would
// connect to the server it names and offer the machine's credentials.
// Hosts are .invalid, so nothing is contacted even if a check slipped.
func TestProbeFilesRefusesNetworkShares(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.csv")
	if err := os.WriteFile(plain, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	refused := []string{
		`\\fileserver.invalid\share\out.csv`,
		`//fileserver.invalid/share/x`,
		`\\?\UNC\fileserver.invalid\share\x`,
		`\??\UNC\fileserver.invalid\share\x`,
		`\\.\pipe\paddock-test`,
	}
	// A link on the way to a share (creating one needs Developer Mode or an
	// elevated process; CI runs elevated).
	link := filepath.Join(dir, "link")
	if err := os.Symlink(`\\fileserver.invalid\share`, link); err == nil {
		// The second through a folder that doesn't exist: Win32 drops "missing\.." by text.
		refused = append(refused, filepath.Join(link, "x"), dir+`\missing\..\link\x`)
	} else {
		t.Logf("no symlink: %v", err)
	}
	old := checkFileFn
	var mu sync.Mutex
	var looked []string
	checkFileFn = func(path string, now time.Time) protocol.FileState {
		mu.Lock()
		looked = append(looked, path)
		mu.Unlock()
		return checkFile(path, now)
	}
	t.Cleanup(func() { checkFileFn = old })

	var files []protocol.WatchFile
	for _, p := range append(refused, plain) {
		files = append(files, protocol.WatchFile{Path: p})
	}
	got := probeFiles(files, time.Now(), 5*time.Second)
	for i, p := range refused {
		if got[i].Error != errNetworkShare {
			t.Errorf("%s: %+v", p, got[i])
		}
	}
	if last := got[len(got)-1]; !last.Exists || last.Error != "" {
		t.Errorf("plain file: %+v", last)
	}
	if len(looked) != 1 || looked[0] != plain {
		t.Fatalf("looked up %v", looked)
	}
}

func TestUNCOrDevice(t *testing.T) {
	for p, want := range map[string]bool{
		`\\server\share`: true, `//server/share`: true, `\\?\C:\x`: true, `\\.\COM1`: true, `\??\UNC\s\x`: true,
		`C:\Users\x`: false, `C:/Users/x`: false, `\Windows`: false, `x\y`: false,
	} {
		if got := uncOrDevice(p); got != want {
			t.Errorf("%s: %v, want %v", p, got, want)
		}
	}
}
