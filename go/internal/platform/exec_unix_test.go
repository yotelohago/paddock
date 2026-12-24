//go:build !windows

package platform

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// asRoot makes the lookups behave as for a root agent, with base (a fresh
// directory, mode 0755) standing in for a system directory tree: its owner
// (the test's user) counts as root, and the checks stop above it.
func asRoot(t *testing.T) (base string) {
	t.Helper()
	base, _ = filepath.EvalSymlinks(t.TempDir())
	os.Chmod(base, 0o755)
	me := uint32(os.Getuid())
	oldEuid, oldOwner, oldTop := geteuid, trustedOwner, chainTop
	oldSys, oldLocal, oldUser := systemToolDirs, localToolDirs, userToolDirs
	geteuid = func() int { return 0 }
	trustedOwner = func(uid uint32) bool { return uid == 0 || uid == me }
	chainTop = filepath.Dir(base)
	t.Cleanup(func() {
		geteuid, trustedOwner, chainTop = oldEuid, oldOwner, oldTop
		systemToolDirs, localToolDirs, userToolDirs = oldSys, oldLocal, oldUser
	})
	return base
}

func tool(t *testing.T, dir, name string, dirMode, mode os.FileMode) string {
	t.Helper()
	os.MkdirAll(dir, 0o755)
	os.Chmod(dir, dirMode)
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\necho planted\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, mode)
	return p
}

// A tool planted where a user can write (their Homebrew, Linuxbrew, the
// agent's own PATH) is never what root runs, by name or by path.
func TestRootNeverRunsToolsFromUserDirs(t *testing.T) {
	base := asRoot(t)
	sys := filepath.Join(base, "usr", "bin")
	os.MkdirAll(sys, 0o755)
	brew := filepath.Join(base, "home", "linuxbrew", "bin") // a user's (group-writable, like Homebrew's)
	planted := tool(t, brew, "podman", 0o775, 0o755)
	tool(t, brew, "apt", 0o775, 0o755)
	systemToolDirs, localToolDirs, userToolDirs = []string{sys}, nil, []string{brew}
	t.Setenv("PATH", brew+":"+os.Getenv("PATH"))

	for _, name := range []string{"podman", "apt", planted} {
		if exe, _, err := LookPathAs("", name); err == nil {
			t.Fatalf("root resolved %s to %s", name, exe)
		}
		if _, err := LookPath(name); err == nil {
			t.Fatalf("root LookPath found %s", name)
		}
		if out, err := Run(context.Background(), "", name); err == nil {
			t.Fatalf("root ran %s: %s", name, out)
		}
	}
	if _, _, err := LookPathAs("", planted); err == nil || !strings.Contains(err.Error(), "its group can write to") {
		t.Fatalf("absolute path: %v", err)
	}
	// The same tool in a system directory is found there.
	want := tool(t, sys, "podman", 0o755, 0o755)
	if exe, argv0, err := LookPathAs("", "podman"); err != nil || exe != want || argv0 != want {
		t.Fatalf("%q %q %v", exe, argv0, err)
	}
}

func TestRootExecutable(t *testing.T) {
	base := asRoot(t)
	good := tool(t, filepath.Join(base, "sys"), "ok", 0o755, 0o755)
	if real, err := RootExecutable(good); err != nil || real != good {
		t.Fatalf("%q %v", real, err)
	}
	for name, p := range map[string]string{
		"group-writable dir":  tool(t, filepath.Join(base, "gw"), "x", 0o775, 0o755),
		"world-writable dir":  tool(t, filepath.Join(base, "ww"), "x", 0o777, 0o755),
		"group-writable file": tool(t, filepath.Join(base, "sys2"), "gw", 0o755, 0o775),
		"not executable":      tool(t, filepath.Join(base, "sys3"), "nx", 0o755, 0o644),
	} {
		if _, err := RootExecutable(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A link in a trusted directory to a file a user can change: refused.
	evil := tool(t, filepath.Join(base, "user"), "docker", 0o777, 0o755)
	link := filepath.Join(base, "sys", "docker")
	os.Symlink(evil, link)
	if _, err := RootExecutable(link); err == nil {
		t.Fatal("link to a user's file accepted")
	}
	// A link to a trusted file: the resolved file is what runs, argv[0] the link.
	link2 := filepath.Join(base, "sys", "sh")
	os.Symlink(good, link2)
	systemToolDirs, localToolDirs = []string{filepath.Join(base, "sys")}, nil
	if exe, argv0, err := LookPathAs("", "sh"); err != nil || exe != good || argv0 != link2 {
		t.Fatalf("%q %q %v", exe, argv0, err)
	}
	// Owned by someone other than root: refused.
	trustedOwner = func(uid uint32) bool { return uid == 0 }
	if _, err := RootExecutable(good); err == nil || !strings.Contains(err.Error(), "not root") {
		t.Fatalf("user-owned: %v", err)
	}
}

// Root's commands get a PATH of system directories only; another user's
// get their own tools too.
func TestRootPATH(t *testing.T) {
	base := asRoot(t)
	local := filepath.Join(base, "local")
	os.MkdirAll(local, 0o755)
	goos0 := goos
	t.Cleanup(func() { goos = goos0 })
	systemToolDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	for _, c := range []struct {
		goos      string
		localMode os.FileMode
		want      string
	}{
		{"linux", 0o755, "/usr/sbin:/usr/bin:/sbin:/bin:" + local},
		{"linux", 0o775, "/usr/sbin:/usr/bin:/sbin:/bin"}, // a group can write to it: left out
		{"darwin", 0o755, "/usr/sbin:/usr/bin:/sbin:/bin"},
	} {
		goos = c.goos
		localToolDirs = map[string][]string{c.goos: {local}}
		os.Chmod(local, c.localMode)
		if got := RootPATH(); got != c.want {
			t.Errorf("%s %o: %q want %q", c.goos, c.localMode, got, c.want)
		}
	}
	cmd := exec.Command("/bin/true")
	if err := prepare(cmd, ""); err != nil {
		t.Fatal(err)
	}
	for _, e := range cmd.Env {
		if strings.HasPrefix(e, "PATH=") && (strings.Contains(e, "homebrew") || strings.Contains(e, "linuxbrew")) {
			t.Fatalf("root's PATH: %s", e)
		}
	}
	if !strings.Contains(UserPATH(), "/opt/homebrew/bin") {
		t.Fatalf("a user's PATH: %s", UserPATH())
	}
}
