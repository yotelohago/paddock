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
