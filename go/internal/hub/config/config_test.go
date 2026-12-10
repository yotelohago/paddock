package config

import (
	"os"
	"path/filepath"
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
