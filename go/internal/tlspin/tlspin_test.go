package tlspin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/auth"
)

func TestIdentityPersistsAndPinWorks(t *testing.T) {
	dir := t.TempDir()
	cert, fp, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, fp2, err := LoadOrCreate(dir)
	if err != nil || fp2 != fp || len(fp) != 64 {
		t.Fatalf("fingerprint not stable: %s vs %s (%v)", fp, fp2, err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	if resp, err := HTTPClient("SHA256:"+strings.ToUpper(fp), 5*time.Second).Get(srv.URL); err != nil {
		t.Fatalf("pinned client: %v", err)
	} else {
		resp.Body.Close()
	}
	_, other, _ := LoadOrCreate(t.TempDir())
	if _, err := HTTPClient(other, 5*time.Second).Get(srv.URL); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("wrong pin accepted: %v", err)
	}
	// Without a pin, a self-signed hub is rejected (system roots).
	if _, err := HTTPClient("", 5*time.Second).Get(srv.URL); err == nil {
		t.Fatal("self-signed hub accepted without a pin")
	}
	if g := Grouped(fp); len(strings.Fields(g)) != 8 {
		t.Fatalf("grouped %q", g)
	}
}

// The fixture lets the Swift and Kotlin clients check they compute the same
// fingerprint and pin half as Go. It carries example names only (hub.example,
// 192.0.2.10, 2001:db8::10): never copy a real hub's certificate here, since
// LoadOrCreate puts the machine's host name and addresses in its certificate.
// Regenerate with (see protocol/fixtures/tls/README.md):
//
//	PADDOCK_WRITE_FIXTURES=1 go test ./internal/tlspin -run '^TestFixture$'
func TestFixture(t *testing.T) {
	dir := "../../../protocol/fixtures/tls"
	if os.Getenv("PADDOCK_WRITE_FIXTURES") == "1" {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: fixtureHost},
			NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames: []string{fixtureHost}, IPAddresses: fixtureIPs()}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "hub-cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
		cert, _ := x509.ParseCertificate(der)
		fp, _ := Fingerprint(cert)
		b, _ := json.MarshalIndent(map[string]string{"fingerprint": fp, "pinPart": auth.PinPart(fp),
			"note": "test certificate for hub.example (key discarded); fingerprint = sha256 of the 65-byte X9.63 public key"}, "", "  ")
		os.WriteFile(filepath.Join(dir, "hub-cert.json"), append(b, '\n'), 0o644)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "hub-cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	var want struct{ Fingerprint, PinPart string }
	b, _ := os.ReadFile(filepath.Join(dir, "hub-cert.json"))
	json.Unmarshal(b, &want)
	if got, _ := Fingerprint(cert); got != want.Fingerprint {
		t.Fatalf("fixture fingerprint %s, want %s", got, want.Fingerprint)
	}
	if got := auth.PinPart(want.Fingerprint); got != want.PinPart {
		t.Fatalf("fixture pin half %s, want %s", got, want.PinPart)
	}
	// This is a public repository: the certificate names example hosts only.
	ips := fmt.Sprint(cert.IPAddresses)
	if cert.Subject.CommonName != fixtureHost || fmt.Sprint(cert.DNSNames) != "["+fixtureHost+"]" || ips != fmt.Sprint(fixtureIPs()) {
		t.Fatalf("fixture certificate names %q %v %s, want only %s and %v", cert.Subject.CommonName, cert.DNSNames, ips, fixtureHost, fixtureIPs())
	}
}

const fixtureHost = "hub.example"

func fixtureIPs() []net.IP { return []net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8::10")} }

// An RSA "corporate" certificate: Go and Swift must agree on its fingerprint
// (sha256 of the PKCS#1 public key). Regenerate with PADDOCK_WRITE_FIXTURES=1.
func TestRSAFixture(t *testing.T) {
	dir := "../../../protocol/fixtures/tls"
	if os.Getenv("PADDOCK_WRITE_FIXTURES") == "1" {
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "paddock.corp.example"},
			NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
			DNSNames: []string{"paddock.corp.example"}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, "corp-cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
		cert, _ := x509.ParseCertificate(der)
		fp, _ := Fingerprint(cert)
		b, _ := json.MarshalIndent(map[string]string{"fingerprint": fp, "note": "RSA test certificate (key discarded); fingerprint = sha256 of the PKCS#1 public key"}, "", "  ")
		os.WriteFile(filepath.Join(dir, "corp-cert.json"), append(b, '\n'), 0o644)
	}
	got, err := CertFileFingerprint(filepath.Join(dir, "corp-cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	var want struct{ Fingerprint string }
	b, _ := os.ReadFile(filepath.Join(dir, "corp-cert.json"))
	json.Unmarshal(b, &want)
	if got != want.Fingerprint || got == "" {
		t.Fatalf("RSA fixture fingerprint %s, want %s", got, want.Fingerprint)
	}
}
