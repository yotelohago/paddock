// Package config reads hub configuration from the environment (SPEC §8).
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Config struct {
	Listen            string        // PADDOCK_LISTEN, default ":8080"
	DBPath            string        // PADDOCK_DB_PATH, default "paddock.db"
	AdminToken        string        // PADDOCK_ADMIN_TOKEN, optional static token (development/bootstrap)
	PublicURL         string        // PADDOCK_PUBLIC_URL: the address shown in Add Machine; default https://<PublicDomain>
	PublicDomain      string        // PADDOCK_PUBLIC_DOMAIN: enables public mode (ACME certificate for this name)
	PublicListen      string        // PADDOCK_PUBLIC_LISTEN, default ":443" (the ACME TLS-ALPN-01 check needs 443)
	ACMEEmail         string        // PADDOCK_ACME_EMAIL, optional account contact for expiry notices
	ACMEDirectory     string        // PADDOCK_ACME_DIRECTORY: "" = Let's Encrypt, "staging", or a directory URL
	UnresponsiveAfter time.Duration // PADDOCK_UNRESPONSIVE_AFTER, default 45s
	OfflineAfter      time.Duration // PADDOCK_OFFLINE_AFTER, default 120s
	LogLevel          string        // PADDOCK_LOG_LEVEL: debug|info|warn|error
	TLS               bool          // PADDOCK_TLS: on (default) serves HTTPS with the hub's pinned key; off for a TLS-terminating proxy
	// Offline (PADDOCK_OFFLINE=on): the hub never reaches the internet.
	// Tailscale and public mode (Let's Encrypt) can't be turned on, not even
	// from an admin app. (Nothing else in the hub goes online anyway.)
	Offline bool
	// TLSCert/TLSKey (PADDOCK_TLS_CERT, PADDOCK_TLS_KEY): PEM files of a
	// corporate certificate (chain first) served instead of the hub's own
	// key. Reloaded when the files change. Agents then pin its key, or trust
	// the corporate CA (paddock agent enroll --hub-ca).
	TLSCert, TLSKey string
}

// Getenv reads a setting from PADDOCK_X, or from the file named by
// PADDOCK_X_FILE (Docker/Kubernetes secrets, mounted Secrets Manager
// values); trailing newlines are dropped. The variable wins over the file.
func Getenv(k string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	if f := os.Getenv(k + "_FILE"); f != "" {
		if b, err := os.ReadFile(ExpandHome(f)); err == nil {
			return strings.TrimRight(string(b), "\r\n")
		}
	}
	return ""
}

// OfflineEnabled reads PADDOCK_OFFLINE (default off).
func OfflineEnabled() bool {
	switch strings.ToLower(Getenv("PADDOCK_OFFLINE")) {
	case "on", "1", "true", "yes":
		return true
	}
	return false
}

// MCPEnabled reads PADDOCK_MCP (default off): the LLM access endpoint at
// /mcp (SPEC §20). Token management works either way.
func MCPEnabled() bool {
	switch strings.ToLower(Getenv("PADDOCK_MCP")) {
	case "on", "1", "true", "yes":
		return true
	}
	return false
}

// fileSettings are the settings that may come from a file (PADDOCK_X_FILE).
// Not PADDOCK_LOG_FILE: that's a path the hub writes its log to.
var fileSettings = []string{
	"PADDOCK_ADMIN_TOKEN", "PADDOCK_PUBLIC_URL", "PADDOCK_PUBLIC_DOMAIN", "PADDOCK_PUBLIC_LISTEN",
	"PADDOCK_ACME_EMAIL", "PADDOCK_ACME_DIRECTORY", "PADDOCK_TLS_CERT", "PADDOCK_TLS_KEY",
	"PADDOCK_BACKUP_PASSPHRASE", "PADDOCK_DB_PATH", "PADDOCK_LISTEN", "PADDOCK_LOG_LEVEL",
	"PADDOCK_OFFLINE", "PADDOCK_TLS", "PADDOCK_BONJOUR", "PADDOCK_TAILSCALE",
	"PADDOCK_UNRESPONSIVE_AFTER", "PADDOCK_OFFLINE_AFTER", "TS_AUTHKEY", "PADDOCK_MCP",
}

// checkSecretFiles fails when a *_FILE setting names a file the hub can't
// read, instead of silently running without the secret.
func checkSecretFiles() error {
	for _, k := range fileSettings {
		f := os.Getenv(k + "_FILE")
		if f == "" {
			continue
		}
		if _, err := os.ReadFile(ExpandHome(f)); err != nil {
			return fmt.Errorf("%s_FILE: %w (the hub runs as user %d)", k, err, os.Getuid())
		}
	}
	return nil
}

func FromEnv() (Config, error) {
	if err := checkSecretFiles(); err != nil {
		return Config{}, err
	}
	c := Config{
		Listen:        env("PADDOCK_LISTEN", ":8080"),
		DBPath:        ExpandHome(env("PADDOCK_DB_PATH", "paddock.db")),
		AdminToken:    Getenv("PADDOCK_ADMIN_TOKEN"),
		PublicURL:     Getenv("PADDOCK_PUBLIC_URL"),
		PublicDomain:  strings.ToLower(strings.TrimSuffix(strings.TrimSpace(Getenv("PADDOCK_PUBLIC_DOMAIN")), ".")),
		PublicListen:  env("PADDOCK_PUBLIC_LISTEN", ":443"),
		ACMEEmail:     Getenv("PADDOCK_ACME_EMAIL"),
		ACMEDirectory: Getenv("PADDOCK_ACME_DIRECTORY"),
		LogLevel:      env("PADDOCK_LOG_LEVEL", "info"),
		TLS:           TLSEnabled(),
		Offline:       OfflineEnabled(),
		TLSCert:       Getenv("PADDOCK_TLS_CERT"),
		TLSKey:        Getenv("PADDOCK_TLS_KEY"),
	}
	var err error
	if c.UnresponsiveAfter, err = dur("PADDOCK_UNRESPONSIVE_AFTER", 45*time.Second); err != nil {
		return c, err
	}
	if c.OfflineAfter, err = dur("PADDOCK_OFFLINE_AFTER", 120*time.Second); err != nil {
		return c, err
	}
	if c.AdminToken != "" && len(c.AdminToken) < 16 {
		return c, errors.New("PADDOCK_ADMIN_TOKEN must be at least 16 characters (e.g. `openssl rand -base64 32`), or unset to use pairing only")
	}
	if c.OfflineAfter <= c.UnresponsiveAfter {
		return c, errors.New("PADDOCK_OFFLINE_AFTER must be greater than PADDOCK_UNRESPONSIVE_AFTER")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return c, errors.New("PADDOCK_TLS_CERT and PADDOCK_TLS_KEY go together")
	}
	if c.TLSCert != "" {
		if !c.TLS {
			return c, errors.New("PADDOCK_TLS_CERT needs PADDOCK_TLS on")
		}
		if c.PublicDomain != "" {
			return c, errors.New("PADDOCK_TLS_CERT and PADDOCK_PUBLIC_DOMAIN don't go together: public mode gets its certificate from Let's Encrypt")
		}
	}
	if c.Offline {
		if c.PublicDomain != "" {
			return c, errors.New("PADDOCK_OFFLINE is on: public mode (PADDOCK_PUBLIC_DOMAIN, Let's Encrypt) needs the internet")
		}
		switch strings.ToLower(Getenv("PADDOCK_TAILSCALE")) {
		case "on", "1", "true", "yes":
			return c, errors.New("PADDOCK_OFFLINE is on: Tailscale (PADDOCK_TAILSCALE=on) needs the internet")
		}
	}
	if c.PublicDomain != "" {
		if !c.TLS {
			return c, errors.New("PADDOCK_PUBLIC_DOMAIN needs PADDOCK_TLS on (the public certificate is issued for the hub's own key)")
		}
		if !validDomain(c.PublicDomain) {
			return c, fmt.Errorf("PADDOCK_PUBLIC_DOMAIN %q is not a DNS name like hub.example.com", c.PublicDomain)
		}
		if c.ACMEDirectory == "staging" {
			c.ACMEDirectory = "https://acme-staging-v02.api.letsencrypt.org/directory"
		}
		if c.PublicURL == "" {
			c.PublicURL = "https://" + c.PublicDomain
			if _, port, err := net.SplitHostPort(c.PublicListen); err == nil && port != "443" {
				c.PublicURL += ":" + port
			}
		}
	}
	return c, nil
}

// StaticAdminToken is the static admin token the hub accepts ("" none).
// With PADDOCK_PUBLIC_URL set but not public mode (a reverse proxy of the
// user's own in front), every request arrives from the proxy, so the hub
// can't tell internet requests from local ones: it has none of public
// mode's protections (per-IP limits, the static token refused from the
// internet) and refuses the static token altogether. ignored says so.
func (c Config) StaticAdminToken() (token string, ignored bool) {
	if c.AdminToken == "" {
		return "", false
	}
	if c.PublicURL != "" && c.PublicDomain == "" {
		return "", true
	}
	return c.AdminToken, false
}

// BonjourEnabled reads PADDOCK_BONJOUR (default on): announce the hub on the LAN.
func BonjourEnabled() bool {
	switch strings.ToLower(Getenv("PADDOCK_BONJOUR")) {
	case "off", "0", "false", "no":
		return false
	}
	return true
}

// TLSEnabled reads PADDOCK_TLS (default on).
func TLSEnabled() bool {
	switch strings.ToLower(Getenv("PADDOCK_TLS")) {
	case "off", "0", "false", "no":
		return false
	}
	return true
}

// validDomain: at least two labels of letters, digits and hyphens; no IPs, no wildcards.
func validDomain(d string) bool {
	if len(d) > 253 || net.ParseIP(d) != nil {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func env(k, def string) string {
	if v := Getenv(k); v != "" {
		return v
	}
	return def
}

func dur(k string, def time.Duration) (time.Duration, error) {
	v := Getenv(k)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", k, err)
	}
	return d, nil
}

// ExpandHome turns a leading "~/" into the user's home directory: launchd and
// systemd unit files can't expand it (the Mac app's "This Mac" hub uses it).
func ExpandHome(p string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, rest)
		}
	}
	return p
}
