// Package tlspin manages the hub's TLS identity and pins it by public key
// (SPEC §10): fingerprint = hex SHA-256 of the hub's 65-byte X9.63 P-256 key.
// Pinning the key (not the certificate) survives certificate renewal.
package tlspin

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Fingerprint of a certificate's public key.
func Fingerprint(cert *x509.Certificate) (string, error) {
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return "", errors.New("hub key is not ECDSA P-256")
	}
	k, err := pub.ECDH()
	if err != nil || k.Curve() != ecdh.P256() {
		return "", errors.New("hub key is not P-256")
	}
	sum := sha256.Sum256(k.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

// Normalize accepts "sha256:…", spaces and upper case.
func Normalize(fp string) string {
	fp = strings.ToLower(strings.TrimSpace(fp))
	fp = strings.TrimPrefix(fp, "sha256:")
	return strings.NewReplacer(" ", "", ":", "", "-", "").Replace(fp)
}

// Grouped renders a fingerprint for people: "9f3a 12bc …" (first 32 hex chars).
func Grouped(fp string) string {
	fp = Normalize(fp)
	var parts []string
	for i := 0; i < len(fp) && i < 32; i += 4 {
		parts = append(parts, fp[i:min(i+4, len(fp))])
	}
	return strings.Join(parts, " ")
}

// ReadFingerprint reads the fingerprint of the hub certificate in dir without
// creating anything (e.g. for a health check run next to the hub).
func ReadFingerprint(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "hub-tls.crt"))
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", errors.New("hub-tls.crt: no PEM certificate")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "", err
	}
	return Fingerprint(leaf)
}

// LoadOrCreate returns the hub's certificate from dir, creating a P-256 key and a
// 10-year self-signed certificate on first use. The key file is 0600.
func LoadOrCreate(dir string) (tls.Certificate, string, error) {
	certPath, keyPath := filepath.Join(dir, "hub-tls.crt"), filepath.Join(dir, "hub-tls.key")
	if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			return c, "", err
		}
		c.Leaf = leaf
		fp, err := Fingerprint(leaf)
		return c, fp, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return tls.Certificate{}, "", fmt.Errorf("hub TLS identity: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	host, _ := os.Hostname()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Paddock hub " + host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames(host),
		IPAddresses:  localIPs(),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return tls.Certificate{}, "", err
	}
	return LoadOrCreate(dir)
}

func dnsNames(host string) []string {
	names := []string{"localhost"}
	if host != "" {
		short := strings.TrimSuffix(host, ".local")
		names = append(names, short, short+".local")
	}
	return names
}

func localIPs() []net.IP {
	ips := []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			ips = append(ips, n.IP)
		}
	}
	return ips
}

// ClientConfig returns a TLS config that trusts exactly the pinned hub key
// (hostname and CA are not checked; the pin is the identity). With an empty
// fingerprint it uses the system roots (public certificates, Tailscale HTTPS).
func ClientConfig(fingerprint string) *tls.Config {
	want := Normalize(fingerprint)
	if want == "" {
		return &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // replaced by VerifyPeerCertificate below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("hub presented no certificate")
			}
			leaf, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			got, err := Fingerprint(leaf)
			if err != nil {
				return err
			}
			if got != want {
				return fmt.Errorf("hub key fingerprint mismatch: got %s, pinned %s (wrong hub or interception)", Grouped(got), Grouped(want))
			}
			return nil
		},
	}
}

// HTTPClient is an http.Client that trusts only the pinned hub.
func HTTPClient(fingerprint string, timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = ClientConfig(fingerprint)
	return &http.Client{Transport: tr, Timeout: timeout}
}
