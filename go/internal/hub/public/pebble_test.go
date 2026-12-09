package public

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestObtainFromPebble runs a real ACME order against Let's Encrypt's test CA
// (https://github.com/letsencrypt/pebble), which validates TLS-ALPN-01 by
// connecting to localhost:5001. Skipped unless PADDOCK_PEBBLE is the pebble
// source directory, with pebble running from it:
//
//	cd $PEBBLE && pebble -config test/config/pebble-config.json
//	PADDOCK_PEBBLE=$PEBBLE go test ./internal/hub/public -run Pebble
func TestObtainFromPebble(t *testing.T) {
	dir := os.Getenv("PADDOCK_PEBBLE")
	if dir == "" {
		t.Skip("PADDOCK_PEBBLE not set")
	}
	pem, err := os.ReadFile(filepath.Join(dir, "test/certs/pebble.minica.pem"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}, Timeout: 30 * time.Second}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &Certs{Domain: "localhost", Dir: t.TempDir(), Key: key, DirectoryURL: "https://localhost:14000/dir", HTTPClient: client}
	// "localhost" may resolve to ::1 or 127.0.0.1: answer the CA on both.
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})}
	defer srv.Close()
	for _, addr := range []string{"127.0.0.1:5001", "[::1]:5001"} {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		go srv.Serve(tls.NewListener(ln, c.TLSConfig()))
	}

	if err := c.Obtain(context.Background()); err != nil {
		t.Fatal(err)
	}
	cur := c.Current()
	if !samePublicKey(cur.Leaf.PublicKey, &key.PublicKey) {
		t.Fatal("certificate is not for the hub key")
	}
	// The issued chain verifies against pebble's (per-run) root.
	resp, err := client.Get("https://localhost:15000/roots/0")
	if err != nil {
		t.Fatal(err)
	}
	rootPEM, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	issued := x509.NewCertPool()
	issued.AppendCertsFromPEM(rootPEM)
	inter := x509.NewCertPool()
	for _, der := range cur.Certificate[1:] {
		ic, _ := x509.ParseCertificate(der)
		inter.AddCert(ic)
	}
	if _, err := cur.Leaf.Verify(x509.VerifyOptions{DNSName: "localhost", Roots: issued, Intermediates: inter}); err != nil {
		t.Fatal(err)
	}
	// Stored and reloaded after a restart.
	again := &Certs{Domain: "localhost", Dir: c.Dir, Key: key}
	if err := again.Load(); err != nil || again.NeedsRenewal(time.Now()) {
		t.Fatalf("reload: %v", err)
	}
	t.Logf("issued by %q, expires %s", cur.Leaf.Issuer.CommonName, cur.Leaf.NotAfter.Format(time.DateOnly))
}
