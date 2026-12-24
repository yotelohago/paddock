//go:build windows && !readonly

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The MSI msiexec gets is the one whose hash was signed, and stays so while
// it's held: nobody can write, replace or delete it.
func TestOpenHeldFile(t *testing.T) {
	dir := t.TempDir()
	msi := filepath.Join(dir, "paddock_9.9.9_windows_amd64.msi")
	body := []byte("signed package")
	os.WriteFile(msi, body, 0o600)
	sum := sha256.Sum256(body)
	want := hex.EncodeToString(sum[:])

	if _, err := openHeldFile(msi, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("wrong hash: %v", err)
	}
	f, err := openHeldFile(msi, want)
	if err != nil {
		t.Fatal(err)
	}
	if w, err := os.OpenFile(msi, os.O_WRONLY, 0); err == nil {
		w.Close()
		t.Error("written while held")
	}
	if err := os.Rename(msi, msi+".old"); err == nil {
		t.Error("renamed while held")
	}
	if err := os.Remove(msi); err == nil {
		t.Error("deleted while held")
	}
	if r, err := os.Open(msi); err != nil { // msiexec reads it
		t.Errorf("a reader is refused: %v", err)
	} else {
		r.Close()
	}
	f.Close()

	link := filepath.Join(dir, "second-name.msi")
	if err := os.Link(msi, link); err == nil {
		if _, err := openHeldFile(msi, want); err == nil {
			t.Error("a file with a second name (hard link) accepted")
		}
	}
}
