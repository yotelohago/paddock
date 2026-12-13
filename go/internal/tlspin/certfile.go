package tlspin

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// CertFiles serves a certificate from PEM files (a corporate certificate),
// reloading it when the files change, at most once every few seconds.
type CertFiles struct {
	CertPath, KeyPath string

	mu      sync.Mutex
	cert    *tls.Certificate
	fp      string
	stamp   string
	checked time.Time
}

func (c *CertFiles) stampNow() string {
	a, _ := os.Stat(c.CertPath)
	b, _ := os.Stat(c.KeyPath)
	if a == nil || b == nil {
		return ""
	}
	return fmt.Sprint(a.ModTime().UnixNano(), a.Size(), b.ModTime().UnixNano(), b.Size())
}

// Load reads the files (again); the first load must succeed.
func (c *CertFiles) Load() (string, error) {
	cert, err := tls.LoadX509KeyPair(c.CertPath, c.KeyPath)
	if err != nil {
		return "", fmt.Errorf("PADDOCK_TLS_CERT/KEY: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return "", err
	}
	cert.Leaf = leaf
	fp, err := Fingerprint(leaf)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fp != "" && c.fp != fp {
		slog.Warn("the hub's certificate now has a different key: agents that pin the old key can't connect until re-pinned (or use --hub-ca)",
			"fingerprint", fp, "previous", c.fp)
	}
	c.cert, c.fp, c.stamp, c.checked = &cert, fp, c.stampNow(), time.Now()
	slog.Info("hub certificate loaded", "file", c.CertPath, "subject", leaf.Subject.String(), "notAfter", leaf.NotAfter, "fingerprint", fp)
	return fp, nil
}

// Fingerprint of the certificate being served now.
func (c *CertFiles) Fingerprint() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fp
}

// GetCertificate is for tls.Config: the current certificate, reloaded if the
// files changed (a bad new file keeps the old certificate and logs why).
func (c *CertFiles) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	due := time.Since(c.checked) > 5*time.Second
	if due {
		c.checked = time.Now()
	}
	cur, stamp := c.cert, c.stamp
	c.mu.Unlock()
	if due && c.stampNow() != stamp {
		if _, err := c.Load(); err != nil {
			slog.Error("hub certificate changed but can't be loaded; still serving the previous one", "err", err)
		}
		c.mu.Lock()
		cur = c.cert
		c.mu.Unlock()
	}
	return cur, nil
}
