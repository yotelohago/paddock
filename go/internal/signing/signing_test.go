package signing

import (
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

type vector struct {
	PublicKey string          `json:"publicKey"`
	KeyID     string          `json:"keyId"`
	Signed    protocol.Signed `json:"signed"`
}

func load(t *testing.T, name string) vector {
	raw, err := os.ReadFile("../../../protocol/fixtures/signing/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVectors(t *testing.T) {
	b := load(t, "batch.json")
	kr, err := NewKeyring([]protocol.AdminKey{{KeyID: b.KeyID, PublicKey: b.PublicKey}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := kr.VerifyBatch(b.Signed)
	if err != nil {
		t.Fatal(err)
	}
	if p.Kind != "shell" || len(p.Targets) != 2 || p.HubID != "hub_7f3c9a1e2b4d4e6f" {
		t.Fatalf("%+v", p)
	}
	c := load(t, "cancel.json")
	cp, err := kr.VerifyCancel(c.Signed)
	if err != nil || cp.CommandID != "01JEKZ00000000000000000C01" {
		t.Fatalf("%+v %v", cp, err)
	}
	// Domain separation: a cancel signature is not a batch and vice versa.
	if _, err := kr.VerifyBatch(c.Signed); !errors.Is(err, ErrWrongType) {
		t.Fatalf("cancel accepted as batch: %v", err)
	}
	if _, err := kr.VerifyCancel(b.Signed); !errors.Is(err, ErrWrongType) {
		t.Fatalf("batch accepted as cancel: %v", err)
	}
}

func TestTampering(t *testing.T) {
	b := load(t, "batch.json")
	kr, _ := NewKeyring([]protocol.AdminKey{{KeyID: b.KeyID, PublicKey: b.PublicKey}})
	tampered := b.Signed
	tampered.Payload = tampered.Payload[:len(tampered.Payload)-4] + "AAA="
	if _, err := kr.VerifyBatch(tampered); !errors.Is(err, ErrBadSignature) && !errors.Is(err, ErrMalformed) {
		t.Fatalf("tampered payload: %v", err)
	}
	unknown := b.Signed
	unknown.KeyID = "00000000000000000000000000000000"
	if _, err := kr.VerifyBatch(unknown); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key: %v", err)
	}
	if _, err := NewKeyring([]protocol.AdminKey{{KeyID: "deadbeefdeadbeefdeadbeefdeadbeef", PublicKey: b.PublicKey}}); err == nil {
		t.Fatal("mismatched key id accepted")
	}
	if _, _, err := ParsePublicKey("BAAA"); err == nil {
		t.Fatal("invalid point accepted")
	}
}

func TestCheckWindow(t *testing.T) {
	now := time.Date(2026, 12, 7, 22, 5, 0, 0, time.UTC)
	issued, expires := now.Add(-time.Minute), now.Add(time.Minute)
	if r := CheckWindow(issued, expires, now); r != "" {
		t.Fatal(r)
	}
	if r := CheckWindow(issued, now.Add(-time.Second), now); r != protocol.RejectExpired {
		t.Fatal(r)
	}
	if r := CheckWindow(now.Add(4*time.Minute), now.Add(10*time.Minute), now); r != "" {
		t.Fatal("within skew should pass")
	}
	if r := CheckWindow(now.Add(6*time.Minute), now.Add(10*time.Minute), now); r != protocol.RejectNotYetValid {
		t.Fatal(r)
	}
}

func TestKeySetVector(t *testing.T) {
	v := load(t, "keyset.json")
	kr, err := NewKeyring([]protocol.AdminKey{{KeyID: v.KeyID, PublicKey: v.PublicKey}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := kr.VerifyKeySet(v.Signed)
	if err != nil {
		t.Fatal(err)
	}
	if p.Version != 1 || len(p.Keys) != 2 || p.HubID != "hub_7f3c9a1e2b4d4e6f" || p.Keys[1].DeviceName != "Alex's Mac mini" {
		t.Fatalf("%+v", p)
	}
	// Domain separation both ways.
	if _, err := kr.VerifyBatch(v.Signed); !errors.Is(err, ErrWrongType) {
		t.Fatalf("key set accepted as a batch: %v", err)
	}
	if _, err := kr.VerifyKeySet(load(t, "batch.json").Signed); !errors.Is(err, ErrWrongType) {
		t.Fatalf("batch accepted as a key set: %v", err)
	}
	// Only a trusted key can sign it: the second Mac's key alone can't approve itself.
	other, _ := NewKeyring(p.Keys[1:])
	if _, err := other.VerifyKeySet(v.Signed); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("signed by an untrusted key: %v", err)
	}
}
