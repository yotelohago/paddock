package agent_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/agent"
	"github.com/yotelohago/paddock/go/internal/hub/config"
	"github.com/yotelohago/paddock/go/internal/hub/server"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/tlspin"
)

// corpCA is a test "corporate" CA that issues RSA server certificates.
type corpCA struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
	pem  []byte
}

func newCorpCA(t *testing.T) corpCA {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Corp Root CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return corpCA{c, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// issue writes a server certificate for 127.0.0.1/localhost (new RSA key) to dir.
func (ca corpCA) issue(t *testing.T, dir string, serial int64) (certPath, keyPath string) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "paddock.corp.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath = filepath.Join(dir, "hub.crt"), filepath.Join(dir, "hub.key")
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600)
	return
}

func runHub(t *testing.T, cfg config.Config) func() {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := server.Run(ctx, cfg); err != nil {
			t.Errorf("hub: %v", err)
		}
	}()
	return func() { cancel(); <-done }
}

// enrollAndRun enrolls an agent with the given trust and waits until it's online.
func enrollAndRun(t *testing.T, hubURL, adminURL string, admin *http.Client, fp, caFile string) func() {
	t.Helper()
	req, _ := http.NewRequest("POST", adminURL+"/api/v1/enrollment-tokens", jsonBody(`{"uses":1,"expiresInHours":1}`))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	resp, err := admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var et protocol.EnrollmentTokenResponse
	json.NewDecoder(resp.Body).Decode(&et)
	resp.Body.Close()

	dir := t.TempDir()
	paths := agent.DefaultPaths(dir)
	cfg := agent.DefaultConfig()
	cfg.HubCertFingerprint, cfg.HubCA = fp, caFile
	fpl := &fakePlatform{hw: "TEST-HW-" + filepath.Base(dir)} // one machine per call
	creds, err := agent.Enroll(context.Background(), paths, cfg, hubURL, et.Token, nil, fpl)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	cfg, _ = agent.LoadConfig(paths.ConfigFile)
	if cfg.HubCA != caFile || cfg.HubCertFingerprint != fp {
		t.Fatalf("saved trust: ca=%q fp=%q", cfg.HubCA, cfg.HubCertFingerprint)
	}
	cfg.HeartbeatIntervalSec = 1
	a, err := agent.New(cfg, paths, fpl, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	waitFor(t, 15*time.Second, func() bool {
		r, _ := http.NewRequest("GET", adminURL+"/api/v1/machines/"+creds.AgentID, nil)
		r.Header.Set("Authorization", "Bearer "+adminToken)
		resp, err := admin.Do(r)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		var d protocol.MachineDetail
		json.NewDecoder(resp.Body).Decode(&d)
		return d.Machine.Status == "online"
	})
	return func() { stop(); <-done }
}

func TestCorporateCertificateOnTheHub(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	ca := newCorpCA(t)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "corp-ca.pem")
	os.WriteFile(caFile, ca.pem, 0o600)
	certPath, keyPath := ca.issue(t, dir, 2)
	addr := freePort(t)
	defer runHub(t, config.Config{Listen: addr, DBPath: filepath.Join(dir, "hub.db"), AdminToken: adminToken,
		UnresponsiveAfter: 45 * time.Second, OfflineAfter: 120 * time.Second, TLS: true, TLSCert: certPath, TLSKey: keyPath})()
	admin, err := tlspin.Client("", caFile, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	hub := "https://" + addr
	waitFor(t, 10*time.Second, func() bool { r, err := admin.Get(hub + "/healthz"); return err == nil && r.StatusCode == 200 })

	// (2a) trust the corporate CA: copied into the agent's state on enroll.
	stopCA := enrollAndRun(t, hub, hub, admin, "", caFile)
	defer stopCA()
	// (2b) pin the corporate certificate's (RSA) key.
	fp, err := tlspin.CertFileFingerprint(certPath)
	if err != nil {
		t.Fatal(err)
	}
	stopPin := enrollAndRun(t, hub, hub, admin, fp, "")
	defer stopPin()

	// Renewal with a new key: the hub serves it without a restart.
	time.Sleep(6 * time.Second) // reload check interval
	ca.issue(t, dir, 3)
	waitFor(t, 15*time.Second, func() bool {
		c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: func() *x509.CertPool { p := x509.NewCertPool(); p.AddCert(ca.cert); return p }(), ServerName: "localhost"})
		if err != nil {
			return false
		}
		defer c.Close()
		return c.ConnectionState().PeerCertificates[0].SerialNumber.Int64() == 3
	})
	// An agent pinned to the old key is refused; one trusting the CA isn't.
	if _, err := tlspin.HTTPClient(fp, 5*time.Second).Get(hub + "/healthz"); err == nil {
		t.Fatal("old pin still accepted after a key change")
	}
	if r, err := admin.Get(hub + "/healthz"); err != nil || r.StatusCode != 200 {
		t.Fatalf("CA trust after renewal: %v", err)
	}
}

func TestHubBehindTLSTerminatingProxy(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	ca := newCorpCA(t)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "corp-ca.pem")
	os.WriteFile(caFile, ca.pem, 0o600)
	certPath, keyPath := ca.issue(t, dir, 2)

	// (3) The hub speaks plain HTTP behind the proxy (PADDOCK_TLS=off).
	hubAddr := freePort(t)
	defer runHub(t, config.Config{Listen: hubAddr, DBPath: filepath.Join(dir, "hub.db"), AdminToken: adminToken,
		UnresponsiveAfter: 45 * time.Second, OfflineAfter: 120 * time.Second, TLS: false})()
	target, _ := url.Parse("http://" + hubAddr)
	proxy := httputil.NewSingleHostReverseProxy(target) // passes WebSocket upgrades through
	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := tls.LoadX509KeyPair(certPath, keyPath)
	ps := &http.Server{Handler: proxy, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	go ps.ServeTLS(pl, "", "")
	defer ps.Close()

	admin, _ := tlspin.Client("", caFile, 10*time.Second)
	front := "https://" + pl.Addr().String()
	waitFor(t, 10*time.Second, func() bool { r, err := admin.Get(front + "/readyz"); return err == nil && r.StatusCode == 200 })
	stop := enrollAndRun(t, front, front, admin, "", caFile)
	defer stop()

	// The proxy's certificate isn't trusted without the CA.
	if _, err := (&http.Client{Timeout: 5 * time.Second}).Get(front + "/healthz"); err == nil {
		t.Fatal("proxy certificate accepted without the corporate CA")
	}
}
