package public

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

// issue makes a certificate for pub signed by a throwaway CA.
func issue(t *testing.T, pub any, domain string, notAfter time.Time) []byte {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func newCerts(t *testing.T) (*Certs, *ecdsa.PrivateKey) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &Certs{Domain: "hub.example.com", Dir: t.TempDir(), Key: key, Fallback: tls.Certificate{Certificate: [][]byte{[]byte("fallback")}}}, key
}

func TestCertificateIsForTheHubKeyAndDomain(t *testing.T) {
	c, key := newCerts(t)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	in := time.Now().Add(60 * 24 * time.Hour)

	if err := c.install([][]byte{issue(t, &other.PublicKey, c.Domain, in)}); err == nil {
		t.Fatal("accepted a certificate for another key (the pin would change)")
	}
	if err := c.install([][]byte{issue(t, &key.PublicKey, "evil.example.com", in)}); err == nil {
		t.Fatal("accepted a certificate for another domain")
	}
	if !c.NeedsRenewal(time.Now()) {
		t.Fatal("no certificate yet: should need one")
	}

	der := issue(t, &key.PublicKey, c.Domain, in)
	os.MkdirAll(c.Dir, 0o700)
	os.WriteFile(filepath.Join(c.Dir, "public-cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	if err := c.Load(); err != nil {
		t.Fatal(err)
	}
	if c.NeedsRenewal(time.Now()) {
		t.Fatal("60 days left: no renewal yet")
	}
	if !c.NeedsRenewal(time.Now().Add(31 * 24 * time.Hour)) {
		t.Fatal("29 days left: should renew")
	}
}

func TestGetCertificateServesChallengeOnlyForACME(t *testing.T) {
	c, key := newCerts(t)
	hello := &tls.ClientHelloInfo{ServerName: c.Domain, SupportedProtos: []string{"http/1.1"}}
	got, _ := c.GetCertificate(hello)
	if string(got.Certificate[0]) != "fallback" {
		t.Fatal("before the first certificate the pinned hub certificate is served")
	}

	acmeHello := &tls.ClientHelloInfo{ServerName: c.Domain, SupportedProtos: []string{acme.ALPNProto}}
	if _, err := c.GetCertificate(acmeHello); err == nil {
		t.Fatal("served something for acme-tls/1 with no pending challenge")
	}
	chal := &tls.Certificate{Certificate: [][]byte{[]byte("challenge")}}
	c.challenges = map[string]*tls.Certificate{c.Domain: chal}
	if got, _ := c.GetCertificate(acmeHello); got != chal {
		t.Fatal("challenge certificate not served to the CA")
	}
	if got, _ := c.GetCertificate(hello); string(got.Certificate[0]) != "fallback" {
		t.Fatal("challenge certificate leaked to a normal client")
	}

	if err := c.install([][]byte{issue(t, &key.PublicKey, c.Domain, time.Now().Add(80*24*time.Hour))}); err != nil {
		t.Fatal(err)
	}
	if got, _ := c.GetCertificate(hello); got.Leaf == nil || got.PrivateKey != c.Key {
		t.Fatal("public certificate not served with the hub key")
	}
}

func TestGuardRateLimitsAndBansGuessers(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	g := NewGuard()
	g.Burst, g.Rate = 3, 1
	g.Now = func() time.Time { return now }
	status := http.StatusOK
	h := g.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !FromPublic(r) {
			t.Error("request not marked as public")
		}
		w.WriteHeader(status)
	}))
	do := func(ip string) int {
		r := httptest.NewRequest("GET", "/api/v1/machines", nil)
		r.RemoteAddr = ip + ":5555"
		r.Header.Set("X-Forwarded-For", "10.0.0.1") // never trusted
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}

	for i := 0; i < 3; i++ {
		if c := do("203.0.113.1"); c != 200 {
			t.Fatalf("request %d: %d", i, c)
		}
	}
	if c := do("203.0.113.1"); c != 429 {
		t.Fatalf("burst exceeded: got %d, want 429", c)
	}
	if c := do("203.0.113.2"); c != 200 {
		t.Fatal("another IP was limited too")
	}
	now = now.Add(2 * time.Second)
	if c := do("203.0.113.1"); c != 200 {
		t.Fatal("tokens did not refill")
	}

	// 10 failed authentications in a minute → banned for 15 minutes.
	status = http.StatusUnauthorized
	g.Burst, g.Rate = 100, 100
	for i := 0; i < 10; i++ {
		now = now.Add(time.Second)
		do("198.51.100.7")
	}
	status = http.StatusOK
	if c := do("198.51.100.7"); c != 429 {
		t.Fatalf("guesser not banned: %d", c)
	}
	now = now.Add(16 * time.Minute)
	if c := do("198.51.100.7"); c != 200 {
		t.Fatalf("ban did not expire: %d", c)
	}
}

func TestFromPublicIsFalseElsewhere(t *testing.T) {
	if FromPublic(httptest.NewRequest("GET", "/", nil)) {
		t.Fatal("a LAN request was marked public")
	}
}
