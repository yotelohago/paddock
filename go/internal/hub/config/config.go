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
}

func FromEnv() (Config, error) {
	c := Config{
		Listen:        env("PADDOCK_LISTEN", ":8080"),
		DBPath:        ExpandHome(env("PADDOCK_DB_PATH", "paddock.db")),
		AdminToken:    os.Getenv("PADDOCK_ADMIN_TOKEN"),
		PublicURL:     os.Getenv("PADDOCK_PUBLIC_URL"),
		PublicDomain:  strings.ToLower(strings.TrimSuffix(strings.TrimSpace(os.Getenv("PADDOCK_PUBLIC_DOMAIN")), ".")),
		PublicListen:  env("PADDOCK_PUBLIC_LISTEN", ":443"),
		ACMEEmail:     os.Getenv("PADDOCK_ACME_EMAIL"),
		ACMEDirectory: os.Getenv("PADDOCK_ACME_DIRECTORY"),
		LogLevel:      env("PADDOCK_LOG_LEVEL", "info"),
		TLS:           TLSEnabled(),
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

// BonjourEnabled reads PADDOCK_BONJOUR (default on): announce the hub on the LAN.
func BonjourEnabled() bool {
	switch strings.ToLower(os.Getenv("PADDOCK_BONJOUR")) {
	case "off", "0", "false", "no":
		return false
	}
	return true
}

// TLSEnabled reads PADDOCK_TLS (default on).
func TLSEnabled() bool {
	switch strings.ToLower(os.Getenv("PADDOCK_TLS")) {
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
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func dur(k string, def time.Duration) (time.Duration, error) {
	v := os.Getenv(k)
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
