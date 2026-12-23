package main

import (
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const testToken = "et_abc.DEF-123" // secret-scan:allow (test vector)

func TestEnrollTokenSources(t *testing.T) {
	cases := []struct {
		name, flag, env string
		setEnv          bool
		want, wantErr   string
	}{
		{name: "none", want: ""},
		{name: "flag", flag: testToken, want: testToken},
		{name: "env", env: testToken, setEnv: true, want: testToken},
		{name: "env trimmed", env: " " + testToken + "\n", setEnv: true, want: testToken},
		{name: "empty env is not given", env: "", setEnv: true, flag: testToken, want: testToken},
		{name: "flag and env", flag: testToken, env: "et_other", setEnv: true, wantErr: "give the enrollment token once"},
		{name: "env bad characters", env: "et_x;id", setEnv: true, wantErr: "PADDOCK_ENROLL_TOKEN has unexpected characters"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.setEnv {
				t.Setenv(enrollTokenEnv, c.env)
			} else {
				t.Setenv(enrollTokenEnv, "")
				os.Unsetenv(enrollTokenEnv)
			}
			got, err := enrollToken(c.flag, "")
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("want error %q, got %v", c.wantErr, err)
				}
				noToken(t, err.Error())
			} else if err != nil || got != c.want {
				t.Fatalf("got %q, %v; want %q", got, err, c.want)
			}
			if _, ok := os.LookupEnv(enrollTokenEnv); ok {
				t.Fatal("PADDOCK_ENROLL_TOKEN is still in the environment: commands run from here would inherit it")
			}
		})
	}
}

func noToken(t *testing.T, s string) {
	t.Helper()
	for _, secret := range []string{testToken, "et_other", "et_x", "abc.DEF"} {
		if strings.Contains(s, secret) {
			t.Fatalf("message shows the token: %s", s)
		}
	}
}

func TestEnrollTokenFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		p := filepath.Join(t.TempDir(), "token")
		os.WriteFile(p, []byte(testToken), 0o600)
		if _, err := enrollToken("", p); err == nil || !strings.Contains(err.Error(), "PADDOCK_ENROLL_TOKEN") {
			t.Fatalf("want --token-file refused on Windows, got %v", err)
		}
		return
	}
	t.Setenv(enrollTokenEnv, "")
	os.Unsetenv(enrollTokenEnv)
	t.Setenv("SUDO_UID", "")
	t.Setenv("PKEXEC_UID", "")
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
	link := filepath.Join(dir, "link")
	if err := os.Symlink(write("target", testToken, 0o600), link); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, path, flag string
		want, wantErr    string
	}{
		{name: "good", path: write("good", testToken+"\n", 0o600), want: testToken},
		{name: "no newline", path: write("nonl", testToken, 0o600), want: testToken},
		{name: "world readable", path: write("open", testToken, 0o644), wantErr: "must have mode 0600"},
		{name: "group readable", path: write("group", testToken, 0o640), wantErr: "must have mode 0600"},
		{name: "read-only is not 0600", path: write("ro", testToken, 0o400), wantErr: "must have mode 0600"},
		{name: "symlink", path: link, wantErr: "is a symbolic link"},
		{name: "directory", path: dir, wantErr: "is not a regular file"},
		{name: "missing", path: filepath.Join(dir, "nope"), wantErr: "--token-file"},
		{name: "empty", path: write("empty", "\n", 0o600), wantErr: "is empty"},
		{name: "two lines", path: write("two", testToken+"\net_other\n", 0o600), wantErr: "must hold only the token"},
		{name: "key=value", path: write("kv", "ENROLL_TOKEN="+testToken+"\n", 0o600), wantErr: "must hold only the token"},
		{name: "too large", path: write("big", strings.Repeat("a", maxTokenFile+1), 0o600), wantErr: "too large"},
		{name: "file and flag", path: write("both", testToken, 0o600), flag: "et_other", wantErr: "give the enrollment token once"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := enrollToken(c.flag, c.path)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("want error %q, got %v", c.wantErr, err)
				}
				noToken(t, err.Error())
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("got %q, %v; want %q", got, err, c.want)
			}
		})
	}
	t.Run("file and env", func(t *testing.T) {
		t.Setenv(enrollTokenEnv, "et_other")
		_, err := enrollToken("", write("fe", testToken, 0o600))
		if err == nil || !strings.Contains(err.Error(), "give the enrollment token once") {
			t.Fatalf("want a conflict, got %v", err)
		}
		noToken(t, err.Error())
	})
}

// A file owned by someone other than root, this user and sudo's caller is
// refused. Only root can make one, so this runs only as root.
func TestEnrollTokenFileOwner(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() != 0 {
		t.Skip("needs root to chown")
	}
	t.Setenv("SUDO_UID", "")
	t.Setenv("PKEXEC_UID", "")
	os.Unsetenv(enrollTokenEnv)
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(testToken), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(p, 4242, 4242); err != nil {
		t.Fatal(err)
	}
	if _, err := enrollToken("", p); err == nil || !strings.Contains(err.Error(), "must be owned by root") {
		t.Fatalf("want an owner error, got %v", err)
	}
	t.Setenv("SUDO_UID", "4242")
	if got, err := enrollToken("", p); err != nil || got != testToken {
		t.Fatalf("sudo caller's file: got %q, %v", got, err)
	}
}

// install.sh finds out whether a binary takes the token from the environment
// by looking for PADDOCK_ENROLL_TOKEN in `paddock agent enroll --help`.
func TestEnrollHelpNamesTokenEnv(t *testing.T) {
	var out strings.Builder
	fs := newTestFlagSet(&out)
	var tok, file string
	tokenFlags(fs, &tok, &file)
	fs.PrintDefaults()
	if !strings.Contains(out.String(), enrollTokenEnv) || !strings.Contains(out.String(), "-token-file") {
		t.Fatalf("help lacks the token options: %s", out.String())
	}
}

func newTestFlagSet(w *strings.Builder) *flag.FlagSet {
	fs := flag.NewFlagSet("agent enroll", flag.ContinueOnError)
	fs.SetOutput(w)
	return fs
}
