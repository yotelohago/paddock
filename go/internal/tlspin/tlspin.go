// Package tlspin manages the hub's TLS identity and pins it by public key
// (SPEC §10): fingerprint = hex SHA-256 of the hub's 65-byte X9.63 P-256 key.
// Pinning the key (not the certificate) survives certificate renewal.
package tlspin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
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

// Fingerprint of a certificate's public key: hex SHA-256 of the key's
// standard public encoding, the uncompressed point for EC keys (X9.63; the
// hub's own P-256 key) and PKCS#1 DER for RSA keys (corporate certificates).
// The same bytes Apple's SecKeyCopyExternalRepresentation returns, so the
// admin app computes the same fingerprint.
func Fingerprint(cert *x509.Certificate) (string, error) {
	var raw []byte
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		k, err := pub.ECDH()
		if err != nil {
			return "", fmt.Errorf("hub key: %w", err)
		}
		raw = k.Bytes()
	case *rsa.PublicKey:
		raw = x509.MarshalPKCS1PublicKey(pub)
	default:
		return "", fmt.Errorf("hub key type %T is not supported (use ECDSA or RSA)", cert.PublicKey)
	}
	sum := sha256.Sum256(raw)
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
	return CertFileFingerprint(filepath.Join(dir, "hub-tls.crt"))
}

// CertFileFingerprint is the fingerprint of the first certificate in a PEM file.
func CertFileFingerprint(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return "", fmt.Errorf("%s: no PEM certificate", path)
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

// ErrPinMismatch: the server's key isn't the pinned one. It fails the TLS
// handshake, so nothing (no request, no token) is ever sent to that server.
var ErrPinMismatch = errors.New("hub key fingerprint mismatch")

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
				return fmt.Errorf("%w: got %s, pinned %s (wrong hub or interception)", ErrPinMismatch, Grouped(got), Grouped(want))
			}
			return nil
		},
	}
}

// CAConfig trusts certificates issued by the CAs in caFile (PEM), checking
// the hostname: for hubs with a corporate certificate, or behind a
// TLS-terminating load balancer. caFile "system" (or "") uses the OS store.
func CAConfig(caFile string) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile == "" || caFile == "system" {
		return c, nil
	}
	b, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("hub CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("hub CA %s: no PEM certificates", caFile)
	}
	c.RootCAs = pool
	return c, nil
}

// Client returns an http.Client for a hub: pinned when fingerprint is set,
// otherwise verified against caFile ("system" or "": the OS store).
func Client(fingerprint, caFile string, timeout time.Duration) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if Normalize(fingerprint) != "" {
		tr.TLSClientConfig = ClientConfig(fingerprint)
	} else {
		c, err := CAConfig(caFile)
		if err != nil {
			return nil, err
		}
		tr.TLSClientConfig = c
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

// HTTPClient is an http.Client that trusts only the pinned hub.
func HTTPClient(fingerprint string, timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = ClientConfig(fingerprint)
	return &http.Client{Transport: tr, Timeout: timeout}
}
