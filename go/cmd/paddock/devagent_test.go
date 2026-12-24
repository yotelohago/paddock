package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// scripts/dev-agent.sh install hands a foreground agent's state (its trust
// in admin keys included) to an agent running as root: it takes it only
// from a folder that nobody else can have planted or changed.
func TestDevAgentStateCheck(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("scripts/dev-agent.sh is for macOS")
	}
	if os.Geteuid() == 0 {
		t.Skip("the script refuses to run as root")
	}
	script, err := filepath.Abs("../../../scripts/dev-agent.sh")
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	state := func(name string) string {
		d := filepath.Join(base, name)
		if err := os.MkdirAll(filepath.Join(d, "state"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "state", "credentials.json"), []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		return d
	}
	good := state("good")
	link := filepath.Join(base, "link")
	os.Symlink(good, link)
	withLink := state("with-link")
	os.Symlink("/etc/hosts", filepath.Join(withLink, "state", "trust.json"))
	groupWritable := state("group-writable")
	os.WriteFile(filepath.Join(groupWritable, "state", "trust.json"), []byte(`{}`), 0o600)
	os.Chmod(filepath.Join(groupWritable, "state", "trust.json"), 0o620)
	open := state("open")
	os.Chmod(open, 0o777)
	for dir, want := range map[string]string{good: "ok", link: "not a folder of yours", withLink: "trust.json is a symlink",
		groupWritable: "writable by others", open: "writable by others", filepath.Join(base, "missing"): "not a folder of yours"} {
		out, err := exec.Command("bash", script, "check-state", dir).CombinedOutput()
		if got := strings.TrimSpace(string(out)); !strings.Contains(got, want) || (want == "ok") != (err == nil) {
			t.Errorf("%s: %q (%v), want %q", filepath.Base(dir), got, err, want)
		}
	}
}
