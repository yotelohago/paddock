package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublicMode(t *testing.T) {
	for _, tc := range []struct {
		domain, listen, tls, dir string
		wantURL, wantDir         string
		ok                       bool
	}{
		{domain: "Hub.Example.com.", wantURL: "https://hub.example.com", ok: true},
		{domain: "hub.example.com", listen: ":8443", wantURL: "https://hub.example.com:8443", ok: true},
		{domain: "hub.example.com", dir: "staging", wantURL: "https://hub.example.com", wantDir: "https://acme-staging-v02.api.letsencrypt.org/directory", ok: true},
		{domain: "hub.example.com", tls: "off"},
		{domain: "localhost"},
		{domain: "203.0.113.5"},
		{domain: "*.example.com"},
		{domain: "-bad.example.com"},
	} {
		t.Setenv("PADDOCK_PUBLIC_DOMAIN", tc.domain)
		t.Setenv("PADDOCK_PUBLIC_LISTEN", tc.listen)
		t.Setenv("PADDOCK_TLS", tc.tls)
		t.Setenv("PADDOCK_ACME_DIRECTORY", tc.dir)
		c, err := FromEnv()
		if (err == nil) != tc.ok {
			t.Errorf("%q: err=%v, want ok=%v", tc.domain, err, tc.ok)
			continue
		}
		if tc.ok && (c.PublicURL != tc.wantURL || c.ACMEDirectory != tc.wantDir) {
			t.Errorf("%q: url=%q dir=%q", tc.domain, c.PublicURL, c.ACMEDirectory)
		}
	}
}

func TestExpandHome(t *testing.T) {
	home, _ := os.UserHomeDir()
	if got := ExpandHome("~/Library/Paddock/hub/paddock.db"); got != filepath.Join(home, "Library/Paddock/hub/paddock.db") {
		t.Fatal(got)
	}
	for _, p := range []string{"/var/lib/paddock-hub/paddock.db", "paddock.db", "~user/x", "a/~/b"} {
		if ExpandHome(p) != p {
			t.Fatalf("%s changed", p)
		}
	}
}

func TestSecretsFromFilesAndOffline(t *testing.T) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	os.WriteFile(tok, []byte("from-a-secret-file-0123456789\n"), 0o600)
	t.Setenv("PADDOCK_ADMIN_TOKEN", "")
	t.Setenv("PADDOCK_ADMIN_TOKEN_FILE", tok)
	t.Setenv("PADDOCK_OFFLINE", "on")
	c, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if c.AdminToken != "from-a-secret-file-0123456789" || !c.Offline {
		t.Fatalf("%+v", c)
	}
	t.Setenv("PADDOCK_ADMIN_TOKEN", "the-variable-wins-0123456789")
	if c, _ := FromEnv(); c.AdminToken != "the-variable-wins-0123456789" {
		t.Fatalf("variable should win: %q", c.AdminToken)
	}
	t.Setenv("PADDOCK_PUBLIC_DOMAIN", "hub.example.com")
	if _, err := FromEnv(); err == nil {
		t.Fatal("offline + public mode accepted")
	}
	t.Setenv("PADDOCK_PUBLIC_DOMAIN", "")
	t.Setenv("PADDOCK_ACME_EMAIL_FILE", filepath.Join(dir, "missing"))
	if _, err := FromEnv(); err == nil || !strings.Contains(err.Error(), "PADDOCK_ACME_EMAIL_FILE") {
		t.Fatalf("unreadable secret file: %v", err)
	}
	t.Setenv("PADDOCK_ACME_EMAIL_FILE", "")
	t.Setenv("PADDOCK_PUBLIC_DOMAIN", "")
	t.Setenv("PADDOCK_TAILSCALE", "on")
	if _, err := FromEnv(); err == nil {
		t.Fatal("offline + tailscale accepted")
	}
}

// PADDOCK_LOG_FILE is where the hub writes its log (the Mac app passes
// "~/Library/…", which may not exist yet): not a secret file.
func TestLogFileIsNotASecretFile(t *testing.T) {
	t.Setenv("PADDOCK_LOG_FILE", "~/Library/Application Support/Paddock/hub/logs/does-not-exist-yet.log")
	if _, err := FromEnv(); err != nil {
		t.Fatal(err)
	}
}

// Behind the user's own reverse proxy (PADDOCK_PUBLIC_URL without public
// mode) the hub can't tell internet requests from local ones: the static
// admin token is refused. Public mode tells them apart and refuses it only
// from the internet (auth.Tokens).
func TestStaticAdminTokenRefusedBehindAPublicURL(t *testing.T) {
	for _, tc := range []struct {
		url, domain string
		want        string
		ignored     bool
	}{
		{want: "s3cret-s3cret-16"},
		{domain: "hub.example.com", want: "s3cret-s3cret-16"},
		{url: "https://hub.example.com", ignored: true},
	} {
		c := Config{AdminToken: "s3cret-s3cret-16", PublicURL: tc.url, PublicDomain: tc.domain}
		if tok, ignored := c.StaticAdminToken(); tok != tc.want || ignored != tc.ignored {
			t.Errorf("url %q domain %q: %q %v", tc.url, tc.domain, tok, ignored)
		}
	}
	if tok, ignored := (Config{PublicURL: "https://hub.example.com"}).StaticAdminToken(); tok != "" || ignored {
		t.Errorf("no token: %q %v", tok, ignored)
	}
}
