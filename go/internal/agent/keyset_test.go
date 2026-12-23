package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

type keySetVector struct {
	KeyID     string          `json:"keyId"`
	PublicKey string          `json:"publicKey"`
	Signed    protocol.Signed `json:"signed"`
}

func loadKeySet(t *testing.T) keySetVector {
	raw, err := os.ReadFile("../../../protocol/fixtures/signing/keyset.json")
	if err != nil {
		t.Fatal(err)
	}
	var v keySetVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func agentTrusting(t *testing.T, hub string, keys ...protocol.AdminKey) *Agent {
	return &Agent{Paths: Paths{StateDir: t.TempDir()}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		trust: Trust{HubID: hub, AdminKeys: keys}}
}

func TestApplyKeySet(t *testing.T) {
	v := loadKeySet(t)
	first := protocol.AdminKey{KeyID: v.KeyID, PublicKey: v.PublicKey}

	a := agentTrusting(t, "hub_7f3c9a1e2b4d4e6f", first)
	if !a.applyKeySet(v.Signed) {
		t.Fatal("a set signed by the trusted key was rejected")
	}
	if len(a.trust.AdminKeys) != 2 || a.trust.KeySetVersion != 1 {
		t.Fatalf("trust after: %+v", a.trust)
	}
	saved, _ := LoadTrust(a.Paths)
	if len(saved.AdminKeys) != 2 || saved.KeySetVersion != 1 || saved.KeySet == nil {
		t.Fatalf("not persisted: %+v", saved)
	}
	if a.applyKeySet(v.Signed) {
		t.Fatal("the same version applied twice (replay)")
	}

	// The new Mac's key alone can't make itself trusted.
	var p protocol.KeySetPayload
	raw, _ := base64Decode(v.Signed.Payload)
	json.Unmarshal(raw, &p)
	if agentTrusting(t, "hub_7f3c9a1e2b4d4e6f", p.Keys[1]).applyKeySet(v.Signed) {
		t.Fatal("accepted a set signed by a key this agent doesn't trust")
	}
	if agentTrusting(t, "hub_other", first).applyKeySet(v.Signed) {
		t.Fatal("accepted a set for another hub")
	}
	if agentTrusting(t, "hub_7f3c9a1e2b4d4e6f").applyKeySet(v.Signed) {
		t.Fatal("accepted a set with nothing pinned to check it against")
	}
	tampered := v.Signed
	tampered.Payload = v.Signed.Payload[:len(v.Signed.Payload)-8] + "AAAAAAA="
	if agentTrusting(t, "hub_7f3c9a1e2b4d4e6f", first).applyKeySet(tampered) {
		t.Fatal("accepted a tampered set")
	}
}

func base64Decode(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func TestReplacedByOther(t *testing.T) {
	replaced := websocket.CloseError{Code: websocket.StatusGoingAway, Reason: protocol.CloseReasonReplaced}
	if !replacedByOther(fmt.Errorf("read: %w", replaced)) {
		t.Fatal("wrapped replaced close not detected")
	}
	if replacedByOther(websocket.CloseError{Code: websocket.StatusGoingAway, Reason: "shutting down"}) || replacedByOther(errors.New("eof")) {
		t.Fatal("other errors detected as replaced")
	}
}

// Leaving a hub: a key set signed by the key it removes is valid, because that
// key is trusted when the set is checked. Afterwards the removed key can't
// sign another set.
func TestApplySelfRemovalKeySet(t *testing.T) {
	const hub = "hub_7f3c9a1e2b4d4e6f"
	stay, leave := newTestKey(t), newTestKey(t)
	a := agentTrusting(t, hub, stay.admin, leave.admin)
	a.trust.KeySetVersion = 1

	set := func(version int, keys ...protocol.AdminKey) protocol.KeySetPayload {
		return protocol.KeySetPayload{T: protocol.KeySetPayloadType, HubID: hub, Version: version, Keys: keys, IssuedAt: time.Now()}
	}
	if !a.applyKeySet(leave.sign(t, set(2, stay.admin))) {
		t.Fatal("a self-removal signed by the leaving key was rejected")
	}
	if len(a.trust.AdminKeys) != 1 || a.trust.AdminKeys[0].KeyID != stay.admin.KeyID || a.trust.KeySetVersion != 2 {
		t.Fatalf("trust after: %+v", a.trust)
	}
	if a.applyKeySet(leave.sign(t, set(3, stay.admin, leave.admin))) {
		t.Fatal("the removed key signed itself back in")
	}
	if !a.applyKeySet(stay.sign(t, set(3, stay.admin))) {
		t.Fatal("the remaining key can't sign the next set")
	}
}

type testKey struct {
	key   *ecdsa.PrivateKey
	admin protocol.AdminKey
}

func newTestKey(t *testing.T) testKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := elliptic.Marshal(elliptic.P256(), k.X, k.Y)
	return testKey{key: k, admin: protocol.AdminKey{KeyID: signing.KeyID(raw), PublicKey: base64.StdEncoding.EncodeToString(raw)}}
}

func (k testKey) sign(t *testing.T, payload any) protocol.Signed {
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return protocol.Signed{Payload: base64.StdEncoding.EncodeToString(raw), KeyID: k.admin.KeyID, Signature: base64.StdEncoding.EncodeToString(sig)}
}
