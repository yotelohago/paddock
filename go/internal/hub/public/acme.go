// Package public is the hub's public mode (SPEC §8.4): a publicly trusted
// certificate from an ACME CA (Let's Encrypt) and the guardrails for a listener
// that anyone on the internet can reach.
//
// The certificate is issued for the hub's existing TLS key, so its fingerprint
// (the pin, SPEC §10) is the same on every address — LAN, tailnet and public —
// and across renewals. Pinned agents and pairing codes keep working; clients
// without a pin verify the certificate against the system roots.
package public

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
)

// StagingURL is Let's Encrypt's staging directory (untrusted certificates,
// generous rate limits) for trying public mode out.
const StagingURL = "https://acme-staging-v02.api.letsencrypt.org/directory"

// renewBefore: renew when the certificate has less than this left (Let's
// Encrypt certificates last 90 days or less).
const renewBefore = 30 * 24 * time.Hour

// Certs obtains and renews the public certificate and serves it, plus the
// TLS-ALPN-01 challenge certificates while an order is being validated.
type Certs struct {
	Domain       string
	Email        string          // optional ACME account contact
	DirectoryURL string          // "" = Let's Encrypt
	Dir          string          // where the account key and certificate are kept (0700)
	Key          crypto.Signer   // the hub's TLS key: the certificate is issued for it
	Fallback     tls.Certificate // served until the first certificate arrives (the self-signed hub certificate)
	HTTPClient   *http.Client    // for talking to the CA; nil = default (tests point it at a local CA)

	mu         sync.RWMutex
	cert       *tls.Certificate
	challenges map[string]*tls.Certificate // domain → challenge cert while validating
}

func (c *Certs) certPath() string    { return filepath.Join(c.Dir, "public-cert.pem") }
func (c *Certs) accountPath() string { return filepath.Join(c.Dir, "acme-account.key") }

// GetCertificate is the listener's tls.Config.GetCertificate.
func (c *Certs) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, p := range hello.SupportedProtos {
		if p == acme.ALPNProto {
			if ch := c.challenges[hello.ServerName]; ch != nil {
				return ch, nil
			}
			return nil, errors.New("no ACME challenge pending for " + hello.ServerName)
		}
	}
	if c.cert != nil {
		return c.cert, nil
	}
	return &c.Fallback, nil
}

// TLSConfig for the public listener: HTTP/1.1 (WebSockets) and the ACME
// TLS-ALPN-01 protocol, so only one port (443) needs to be open.
func (c *Certs) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: c.GetCertificate,
		NextProtos:     []string{"http/1.1", acme.ALPNProto},
	}
}

// Current returns the public certificate, or nil before the first one.
func (c *Certs) Current() *tls.Certificate {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cert
}

// Load reads a stored certificate; it is used only if it matches the hub key and domain.
func (c *Certs) Load() error {
	data, err := os.ReadFile(c.certPath())
	if err != nil {
		return err
	}
	var chain [][]byte
	for rest := data; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			chain = append(chain, b.Bytes)
		}
	}
	return c.install(chain)
}

func (c *Certs) install(chain [][]byte) error {
	if len(chain) == 0 {
		return errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return err
	}
	if !samePublicKey(leaf.PublicKey, c.Key.Public()) {
		return errors.New("stored public certificate is for a different key")
	}
	if err := leaf.VerifyHostname(c.Domain); err != nil {
		return err
	}
	c.mu.Lock()
	c.cert = &tls.Certificate{Certificate: chain, PrivateKey: c.Key, Leaf: leaf}
	c.mu.Unlock()
	return nil
}

func samePublicKey(a, b crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	e, ok := a.(equaler)
	return ok && e.Equal(b)
}

// NeedsRenewal reports whether a new certificate should be requested now.
func (c *Certs) NeedsRenewal(now time.Time) bool {
	cur := c.Current()
	return cur == nil || now.After(cur.Leaf.NotAfter.Add(-renewBefore))
}

// Run keeps the certificate valid until ctx ends: obtain now if needed, then
// check twice a day; failures retry with backoff (1 min → 1 h).
func (c *Certs) Run(ctx context.Context) {
	backoff := time.Minute
	for {
		wait := 12 * time.Hour
		if c.NeedsRenewal(time.Now()) {
			if err := c.Obtain(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				slog.Error("public certificate: request failed", "domain", c.Domain, "err", err, "retryIn", backoff.String())
				wait, backoff = backoff, min(backoff*2, time.Hour)
			} else {
				backoff = time.Minute
				slog.Info("public certificate ready", "domain", c.Domain, "expires", c.Current().Leaf.NotAfter.Format(time.DateOnly))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Obtain runs one ACME order for Domain with TLS-ALPN-01 and installs the result.
func (c *Certs) Obtain(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	accountKey, err := c.accountKey()
	if err != nil {
		return err
	}
	client := &acme.Client{Key: accountKey, DirectoryURL: c.DirectoryURL, UserAgent: "paddock-hub", HTTPClient: c.HTTPClient}
	acct := &acme.Account{}
	if c.Email != "" {
		acct.Contact = []string{"mailto:" + c.Email}
	}
	if _, err := client.Register(ctx, acct, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("ACME account: %w", err)
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(c.Domain))
	if err != nil {
		return fmt.Errorf("ACME order: %w", err)
	}
	for _, u := range order.AuthzURLs {
		if err := c.authorize(ctx, client, u); err != nil {
			return err
		}
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		return fmt.Errorf("ACME order not ready: %w", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: c.Domain}, DNSNames: []string{c.Domain},
	}, c.Key)
	if err != nil {
		return err
	}
	chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return fmt.Errorf("ACME finalize: %w", err)
	}
	if err := c.install(chain); err != nil {
		return fmt.Errorf("CA returned an unusable certificate: %w", err)
	}
	var out []byte
	for _, der := range chain {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return writeFile(c.certPath(), out, 0o644)
}

func (c *Certs) authorize(ctx context.Context, client *acme.Client, url string) error {
	authz, err := client.GetAuthorization(ctx, url)
	if err != nil {
		return fmt.Errorf("ACME authorization: %w", err)
	}
	if authz.Status == acme.StatusValid {
		return nil
	}
	var chal *acme.Challenge
	for _, ch := range authz.Challenges {
		if ch.Type == "tls-alpn-01" {
			chal = ch
		}
	}
	if chal == nil {
		return errors.New("the CA offered no tls-alpn-01 challenge")
	}
	cert, err := client.TLSALPN01ChallengeCert(chal.Token, c.Domain)
	if err != nil {
		return err
	}
	c.mu.Lock()
	if c.challenges == nil {
		c.challenges = map[string]*tls.Certificate{}
	}
	c.challenges[c.Domain] = &cert
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.challenges, c.Domain)
		c.mu.Unlock()
	}()
	if _, err := client.Accept(ctx, chal); err != nil {
		return fmt.Errorf("ACME accept: %w", err)
	}
	if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
		return fmt.Errorf("the CA could not reach https://%s on port 443 (DNS pointing here and port 443 forwarded?): %w", c.Domain, err)
	}
	return nil
}

// accountKey loads or creates the ACME account key (separate from the hub key).
func (c *Certs) accountKey() (crypto.Signer, error) {
	if data, err := os.ReadFile(c.accountPath()); err == nil {
		b, _ := pem.Decode(data)
		if b == nil {
			return nil, errors.New("bad ACME account key file")
		}
		return x509.ParseECPrivateKey(b.Bytes)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, _ := x509.MarshalECPrivateKey(k)
	return k, writeFile(c.accountPath(), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
