package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// install.sh --values-file: the file is checked and parsed before the script
// asks for root, so as a normal user a good file gets as far as "run as root"
// and a bad one is refused with its own message.
func TestInstallShValuesFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh is for Linux and macOS")
	}
	if os.Geteuid() == 0 {
		t.Skip("as root install.sh would go on to install")
	}
	script, err := filepath.Abs("../../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := "# from the admin app\nHUB_URL=https://192.0.2.10:8080\n\nENROLL_TOKEN=et_abc.DEF-123\nHUB_FINGERPRINT=0ffdb443\nADMIN_KEYS=42e85a6e,aa11\n"
	link := filepath.Join(dir, "link")
	if err := os.Symlink(write("target", good, 0o600), link); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"good file", []string{"--values-file", write("good", good, 0o600)}, "run as root"},
		{"no trailing newline", []string{"--values-file", write("nonl", "HUB_URL=https://hub.example.com\nENROLL_TOKEN=et_x", 0o600)}, "run as root"},
		{"with --file", []string{"--file", "/tmp/paddock.deb", "--values-file", write("withfile", good, 0o600)}, "run as root"},
		{"values are read", []string{"--values-file", write("hubonly", "HUB_URL=https://hub.example.com\n", 0o600)}, "--hub and --token go together"},
		{"world readable", []string{"--values-file", write("open", good, 0o644)}, "must have mode 0600"},
		{"group readable", []string{"--values-file", write("group", good, 0o640)}, "must have mode 0600"},
		{"symlink", []string{"--values-file", link}, "is a symbolic link"},
		{"directory", []string{"--values-file", dir}, "is not a regular file"},
		{"missing", []string{"--values-file", filepath.Join(dir, "nope")}, "is not a regular file"},
		{"empty path", []string{"--values-file", ""}, "needs a path"},
		{"unknown key", []string{"--values-file", write("unknown", "HUB_URL=https://hub.example.com\nPATH=/tmp\n", 0o600)}, "unknown key PATH"},
		{"not key=value", []string{"--values-file", write("bare", "https://hub.example.com\n", 0o600)}, "expected KEY=VALUE"},
		{"duplicate key", []string{"--values-file", write("dup", "HUB_URL=https://a.example.com\nHUB_URL=https://b.example.com\n", 0o600)}, "HUB_URL is set twice"},
		{"flag and file", []string{"--hub", "https://hub.example.com", "--values-file", write("both", good, 0o600)}, "--hub given twice"},
		{"no shell evaluation", []string{"--values-file", write("subst", "HUB_URL=https://hub.example.com\nENROLL_TOKEN=et_$(id)\n", 0o600)}, "--token has unexpected characters"},
		{"quotes are not stripped", []string{"--values-file", write("quoted", "HUB_URL=\"https://hub.example.com\"\nENROLL_TOKEN=et_x\n", 0o600)}, "--hub has unexpected characters"},
		{"CRLF", []string{"--values-file", write("crlf", "HUB_URL=https://hub.example.com\r\nENROLL_TOKEN=et_x\r\n", 0o600)}, "has unexpected characters"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command("sh", append([]string{script}, c.args...)...)
			cmd.Env = append(os.Environ(), "SUDO_UID=", "PKEXEC_UID=")
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("install.sh succeeded; output: %s", out)
			}
			if !strings.Contains(string(out), c.want) {
				t.Fatalf("want %q in output, got: %s", c.want, out)
			}
			if !strings.HasPrefix(string(out), "paddock install: ") {
				t.Fatalf("want a paddock install: message, got: %s", out)
			}
			if strings.Contains(string(out), "et_abc") {
				t.Fatalf("output shows the token: %s", out)
			}
		})
	}
}

// install.sh --file-sha256: checked with the other options, before the script
// asks for root.
func TestInstallShFileSHA256Options(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh is for Linux and macOS")
	}
	if os.Geteuid() == 0 {
		t.Skip("as root install.sh would go on to install")
	}
	script, err := filepath.Abs("../../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	sum := strings.Repeat("0f", 32)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"with --file", []string{"--file", "/tmp/paddock.deb", "--file-sha256", sum}, "run as root"},
		{"without --file", []string{"--file-sha256", sum}, "--file-sha256 goes with --file"},
		{"too short", []string{"--file", "/tmp/paddock.deb", "--file-sha256", "0f0f"}, "needs the 64 lowercase hex digits"},
		{"uppercase", []string{"--file", "/tmp/paddock.deb", "--file-sha256", strings.ToUpper(sum)}, "--file-sha256 has unexpected characters"},
		{"not hex", []string{"--file", "/tmp/paddock.deb", "--file-sha256", strings.Repeat("zz", 32)}, "--file-sha256 has unexpected characters"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command("sh", append([]string{script}, c.args...)...)
			cmd.Env = append(os.Environ(), "SUDO_UID=", "PKEXEC_UID=")
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("install.sh succeeded; output: %s", out)
			}
			if !strings.Contains(string(out), c.want) {
				t.Fatalf("want %q in output, got: %s", c.want, out)
			}
		})
	}
}

// shFunc cuts one top-level function (`name() {` … a line that is just `}`, or a
// one-line definition) out of install.sh.
func shFunc(t *testing.T, src, name string) string {
	t.Helper()
	lines := strings.Split(src, "\n")
	for i, l := range lines {
		if !strings.HasPrefix(l, name+"() {") {
			continue
		}
		if strings.HasSuffix(strings.TrimSpace(l), "}") {
			return l + "\n"
		}
		for j := i + 1; j < len(lines); j++ {
			if lines[j] == "}" {
				return strings.Join(lines[i:j+1], "\n") + "\n"
			}
		}
	}
	t.Fatalf("install.sh has no function %s", name)
	return ""
}

// --file installs a copy made in install.sh's own temporary folder, and with
// --file-sha256 only a copy with that checksum.
func TestInstallShLocalFileCopiesAndChecks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh is for Linux and macOS")
	}
	b, err := os.ReadFile("../../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	helpers := shFunc(t, src, "die") + shFunc(t, src, "sha256") + shFunc(t, src, "local_file")

	dir := t.TempDir()
	tmp := filepath.Join(dir, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	pkg := filepath.Join(dir, "paddock.deb")
	body := "not really a package\n"
	if err := os.WriteFile(pkg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	// The package's checksum, computed by install.sh's own helper.
	real := func() string {
		out, err := exec.Command("sh", "-c", shFunc(t, src, "sha256")+"sha256 \"$1\"", "sh", pkg).Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}()
	if len(real) != 64 {
		t.Fatalf("sha256 helper printed %q", real)
	}

	run := func(t *testing.T, fileSHA, path string) (string, error) {
		t.Helper()
		script := "set -eu\nTMP=" + tmp + " FILE_SHA=" + fileSHA + "\n" + helpers + "local_file \"$1\" package.deb\n"
		out, err := exec.Command("sh", "-c", script, "sh", path).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	copyPath := filepath.Join(tmp, "package.deb")

	t.Run("matching checksum installs the copy", func(t *testing.T) {
		out, err := run(t, real, pkg)
		if err != nil {
			t.Fatalf("refused: %v: %s", err, out)
		}
		if out != copyPath {
			t.Fatalf("installs %q, want the copy %q", out, copyPath)
		}
		got, err := os.ReadFile(copyPath)
		if err != nil || string(got) != body {
			t.Fatalf("copy = %q, %v", got, err)
		}
		// Changing the original afterwards doesn't change what gets installed.
		if err := os.WriteFile(pkg, []byte("swapped\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(copyPath); string(got) != body {
			t.Fatal("the copy followed the original")
		}
		if err := os.WriteFile(pkg, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("wrong checksum is refused", func(t *testing.T) {
		out, err := run(t, strings.Repeat("0", 64), pkg)
		if err == nil || !strings.Contains(out, "checksum mismatch for paddock.deb: refusing to install") {
			t.Fatalf("want a checksum refusal, got %v: %s", err, out)
		}
	})
	t.Run("no checksum: copied unchecked", func(t *testing.T) {
		out, err := run(t, "", pkg)
		if err != nil || out != copyPath {
			t.Fatalf("got %v: %s", err, out)
		}
	})
	t.Run("not a regular file", func(t *testing.T) {
		out, err := run(t, real, dir)
		if err == nil || !strings.Contains(out, "is not a regular file") {
			t.Fatalf("want a refusal, got %v: %s", err, out)
		}
	})
	t.Run("missing file", func(t *testing.T) {
		out, err := run(t, real, filepath.Join(dir, "nope.deb"))
		if err == nil || !strings.Contains(out, "is not a regular file") {
			t.Fatalf("want a refusal, got %v: %s", err, out)
		}
	})
}

// install.sh hands the token to paddock in its environment when the binary
// supports PADDOCK_ENROLL_TOKEN (it says so in `agent enroll --help`), and as
// --token to older ones. The helpers are cut out of install.sh and run with
// fake paddock binaries that record their arguments and environment.
func TestInstallShTokenNotInArgv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("install.sh is for Linux and macOS")
	}
	src, err := os.ReadFile("../../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	const begin, end = "# --- token helpers", "# --- end of token helpers"
	i, j := strings.Index(string(src), begin), strings.Index(string(src), end)
	if i < 0 || j < i {
		t.Fatal("install.sh lost its token helper markers")
	}
	helpers := string(src[i:j])

	dir := t.TempDir()
	// newHelp: what `agent enroll --help` prints (stderr, exit 2 like Go's flag).
	fake := func(name, help string) string {
		p := filepath.Join(dir, name)
		body := "#!/bin/sh\n" +
			"for a in \"$@\"; do case \"$a\" in -h|--help|-help) printf '%s\\n' '" + help + "' >&2; exit 2 ;; esac; done\n" +
			"printf '%s\\n' \"$@\" > \"$0.argv\"\n" +
			"printf '%s' \"${PADDOCK_ENROLL_TOKEN-unset}\" > \"$0.env\"\n"
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	newBin := fake("paddock-new", "  -token-file string\n    \tor set PADDOCK_ENROLL_TOKEN in the environment")
	oldBin := fake("paddock-old", "  -token string\n    \tenrollment token (et_…)")

	run := func(t *testing.T, script string) {
		t.Helper()
		full := "set -eu\nHUB=https://192.0.2.10:8080 TOKEN=" + testToken + " FP=0ffdb443 CA= KEYS=42e85a6e PROXY=\n" +
			helpers + "\n" + script +
			"\n[ -z \"${PADDOCK_ENROLL_TOKEN+set}\" ] || { echo 'token left in the shell environment'; exit 1; }\n"
		sh := filepath.Join(dir, "run.sh")
		if err := os.WriteFile(sh, []byte(full), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", sh)
		for _, kv := range os.Environ() { // not inherited from the test's environment
			if !strings.HasPrefix(kv, enrollTokenEnv+"=") {
				cmd.Env = append(cmd.Env, kv)
			}
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("helpers failed: %v: %s", err, out)
		}
	}
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	t.Run("new binary: environment", func(t *testing.T) {
		run(t, "enroll_now "+newBin)
		argv := read(newBin + ".argv")
		if strings.Contains(argv, testToken) || strings.Contains(argv, "--token") {
			t.Fatalf("token in argv: %s", argv)
		}
		if want := "agent\nenroll\n--hub\nhttps://192.0.2.10:8080\n--hub-fingerprint\n0ffdb443\n--admin-keys\n42e85a6e\n"; argv != want {
			t.Fatalf("argv = %q, want %q", argv, want)
		}
		if env := read(newBin + ".env"); env != testToken {
			t.Fatalf("PADDOCK_ENROLL_TOKEN = %q", env)
		}
	})
	t.Run("old binary: --token", func(t *testing.T) {
		run(t, "enroll_now "+oldBin)
		argv := read(oldBin + ".argv")
		if !strings.HasSuffix(argv, "--token\n"+testToken+"\n") {
			t.Fatalf("old binary didn't get --token: %q", argv)
		}
		if env := read(oldBin + ".env"); env != "unset" {
			t.Fatalf("old binary got PADDOCK_ENROLL_TOKEN = %q", env)
		}
	})
	t.Run("macOS service install", func(t *testing.T) {
		run(t, "with_token "+newBin+" agent service install --hub \"$HUB\" --replace")
		argv := read(newBin + ".argv")
		if strings.Contains(argv, testToken) || argv != "agent\nservice\ninstall\n--hub\nhttps://192.0.2.10:8080\n--replace\n" {
			t.Fatalf("argv = %q", argv)
		}
		if env := read(newBin + ".env"); env != testToken {
			t.Fatalf("PADDOCK_ENROLL_TOKEN = %q", env)
		}
	})
	t.Run("no hub: no enrollment", func(t *testing.T) {
		os.Remove(newBin + ".argv")
		run(t, "HUB=\nenroll_now "+newBin)
		if _, err := os.Stat(newBin + ".argv"); err == nil {
			t.Fatal("enroll_now ran paddock without --hub")
		}
	})
}
