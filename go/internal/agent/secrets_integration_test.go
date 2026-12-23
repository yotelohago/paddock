//go:build !readonly

package agent_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/agent"
	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

// An admin seals a value to the agent's published key and signs the bundle;
// the hub stores and relays it; the agent writes the file and reports it.
// The hub's database holds no plaintext. A removal deletes the file.
func TestMachineSecretEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test")
	}
	dir := t.TempDir()
	addr, db := freePort(t), filepath.Join(dir, "hub.db")
	defer startHub(t, addr, db)()
	hub := "https://" + addr

	st, err := store.OpenSQLite(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	code, rec := auth.NewPairingCode(hubFingerprint)
	rec.CreatedAt = time.Now().UTC()
	st.CreatePairingCode(context.Background(), rec, rec.CreatedAt.Add(time.Minute), "")
	st.Close()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	raw := elliptic.Marshal(elliptic.P256(), key.X, key.Y)
	var pr protocol.PairResponse
	if c := post(t, hub+"/api/v1/pair", "", protocol.PairRequest{Code: code, AdminPublicKey: base64.StdEncoding.EncodeToString(raw), DeviceName: "Test Mac"}, &pr); c != 201 {
		t.Fatalf("pair %d", c)
	}
	var et protocol.EnrollmentTokenResponse
	post(t, hub+"/api/v1/enrollment-tokens", pr.AdminToken, protocol.EnrollmentTokenRequest{Uses: 1, ExpiresInHours: 1}, &et)
	paths := agent.DefaultPaths(filepath.Join(dir, "agent"))
	creds, err := agent.Enroll(context.Background(), paths, pinnedConfig(), hub, et.Token, []string{signing.KeyID(raw)}, &fakePlatform{})
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := agent.LoadConfig(paths.ConfigFile)
	a, err := agent.New(cfg, paths, &fakePlatform{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	detail := func() protocol.MachineDetail {
		var d protocol.MachineDetail
		adminGetTok(t, addr, pr.AdminToken, "/api/v1/machines/"+creds.AgentID, &d)
		return d
	}
	var pub string
	waitFor(t, 10*time.Second, func() bool {
		d := detail()
		for _, k := range inventorySecretKeys(d) {
			if k.KEM == protocol.SecretKEMX25519 {
				pub = k.Key
			}
		}
		return pub != ""
	})

	sign := func(p protocol.SecretPayload) protocol.Signed {
		b, _ := json.Marshal(p)
		sum := sha256.Sum256(b)
		sig, _ := ecdsa.SignASN1(rand.Reader, key, sum[:])
		return protocol.Signed{Payload: base64.StdEncoding.EncodeToString(b), KeyID: signing.KeyID(raw), Signature: base64.StdEncoding.EncodeToString(sig)}
	}
	const value = "correct-horse-battery-staple"
	pkRaw, _ := base64.StdEncoding.DecodeString(pub)
	pk, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(pkRaw)
	if err != nil {
		t.Fatal(err)
	}
	ct, _ := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), protocol.SecretInfo(pr.HubID, creds.AgentID, "db-password", 1), []byte(value))
	sum := sha256.Sum256(ct)
	p := protocol.SecretPayload{T: protocol.SecretPayloadType, HubID: pr.HubID, Name: "db-password", Version: 1, IssuedAt: time.Now().UTC(),
		Targets: []protocol.SecretTarget{{MachineID: creds.AgentID, KEM: protocol.SecretKEMX25519, Digest: base64.StdEncoding.EncodeToString(sum[:])}}}
	ctB64 := base64.StdEncoding.EncodeToString(ct)

	// The hub refuses a ciphertext that isn't the signed one.
	if c := post(t, hub+"/api/v1/secrets", pr.AdminToken, protocol.SecretsRequest{Bundle: sign(p), Ciphertexts: map[string]string{creds.AgentID: base64.StdEncoding.EncodeToString([]byte("other"))}}, nil); c != 400 {
		t.Fatalf("swapped ciphertext: %d", c)
	}
	if c := post(t, hub+"/api/v1/secrets", pr.AdminToken, protocol.SecretsRequest{Bundle: sign(p), Ciphertexts: map[string]string{creds.AgentID: ctB64}}, nil); c != 201 {
		t.Fatalf("assign: %d", c)
	}
	file := filepath.Join(paths.SecretsDir, "db-password")
	waitFor(t, 10*time.Second, func() bool { b, _ := os.ReadFile(file); return string(b) == value })

	// The app sees the machine's report.
	waitFor(t, 10*time.Second, func() bool {
		var list []protocol.SecretAssignment
		adminGetTok(t, addr, pr.AdminToken, "/api/v1/secrets?machineId="+creds.AgentID, &list)
		return len(list) == 1 && list[0].Status != nil && list[0].Status.Version == 1 && list[0].Status.Error == ""
	})
	// The same version again is a conflict (nothing newer to store).
	if c := post(t, hub+"/api/v1/secrets", pr.AdminToken, protocol.SecretsRequest{Bundle: sign(p), Ciphertexts: map[string]string{creds.AgentID: ctB64}}, nil); c != 409 {
		t.Fatalf("same version: %d", c)
	}

	// Nothing in the hub's files contains the value.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		if containsBytes(b, []byte(value)) {
			t.Fatalf("plaintext found in %s", e.Name())
		}
	}

	// A signed removal deletes the file.
	rm := protocol.SecretPayload{T: protocol.SecretPayloadType, HubID: pr.HubID, Name: "db-password", Version: 2, IssuedAt: time.Now().UTC(), Remove: true,
		Targets: []protocol.SecretTarget{{MachineID: creds.AgentID}}}
	if c := post(t, hub+"/api/v1/secrets", pr.AdminToken, protocol.SecretsRequest{Bundle: sign(rm)}, nil); c != 201 {
		t.Fatalf("remove: %d", c)
	}
	waitFor(t, 10*time.Second, func() bool { _, err := os.Stat(file); return os.IsNotExist(err) })
}

func inventorySecretKeys(d protocol.MachineDetail) []protocol.SecretKey {
	if d.Inventory == nil {
		return nil
	}
	return d.Inventory.SecretKeys
}

func containsBytes(b, sub []byte) bool {
	for i := 0; i+len(sub) <= len(b); i++ {
		if string(b[i:i+len(sub)]) == string(sub) {
			return true
		}
	}
	return false
}
