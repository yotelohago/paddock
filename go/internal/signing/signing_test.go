package signing

import (
	"encoding/base64"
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

// The backup request vector (Swift checks the same one): signature, type,
// and the passphrase digest.
func TestBackupVector(t *testing.T) {
	raw, err := os.ReadFile("../../../protocol/fixtures/signing/backup.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		vector
		HubID            string `json:"hubId"`
		Passphrase       string `json:"passphrase"`
		PassphraseSHA256 string `json:"passphraseSHA256"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	kr, err := NewKeyring([]protocol.AdminKey{{KeyID: v.KeyID, PublicKey: v.PublicKey}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := kr.VerifyBackup(v.Signed)
	if err != nil || p.HubID != v.HubID || p.RequestID == "" {
		t.Fatalf("%+v %v", p, err)
	}
	if got := protocol.BackupPassphraseDigest(v.HubID, v.Passphrase); got != v.PassphraseSHA256 || p.PassphraseSHA256 != got {
		t.Fatalf("passphrase digest %q, vector %q, payload %q", got, v.PassphraseSHA256, p.PassphraseSHA256)
	}
	// Domain separation: a backup request is no cancel or batch, and back.
	if _, err := kr.VerifyCancel(v.Signed); !errors.Is(err, ErrWrongType) {
		t.Fatalf("backup accepted as cancel: %v", err)
	}
	if _, err := kr.VerifyBackup(load(t, "cancel.json").Signed); !errors.Is(err, ErrWrongType) {
		t.Fatalf("cancel accepted as backup: %v", err)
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
	// Valid for longer than MaxLifetime, or ending before it starts: malformed.
	if r := CheckWindow(issued, issued.Add(MaxLifetime), now); r != "" {
		t.Fatalf("exactly MaxLifetime: %s", r)
	}
	if r := CheckWindow(issued, issued.Add(MaxLifetime+time.Second), now); r != protocol.RejectMalformed {
		t.Fatalf("longer than MaxLifetime: %q", r)
	}
	if r := CheckWindow(now.Add(time.Minute), now.Add(-time.Minute), now); r != protocol.RejectMalformed {
		t.Fatalf("expires before issued: %q", r)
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

// The key set chain with roles (SPEC §34.2), shared with the Swift verifier.
func TestKeySetRolesChain(t *testing.T) {
	v1 := load(t, "keyset.json")
	raw, err := os.ReadFile("../../../protocol/fixtures/signing/keyset-roles.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		V2, V3Promote, V3Leave protocol.Signed
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	kr, _ := NewKeyring([]protocol.AdminKey{{KeyID: v1.KeyID, PublicKey: v1.PublicKey}})
	p1, err := kr.VerifyKeySet(v1.Signed)
	if err != nil {
		t.Fatal(err)
	}
	step := func(cur protocol.KeySetPayload, s protocol.Signed) (protocol.KeySetPayload, error) {
		kr, err := NewKeyring(cur.Keys)
		if err != nil {
			return cur, err
		}
		p, err := kr.VerifyKeySet(s)
		if err != nil {
			return cur, err
		}
		if p.Version <= cur.Version {
			return cur, errors.New("old")
		}
		return p, protocol.CheckKeySetRoles(cur.Keys, p.Keys, s.KeyID)
	}
	p2, err := step(p1, f.V2)
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := protocol.KeyRole(p2.Keys, "f910a1a5d3f655e65094e1d1281bf262"); r != protocol.RoleViewer {
		t.Fatalf("v2 role %q", r)
	}
	var re *protocol.KeySetRuleError
	if _, err := step(p2, f.V3Promote); !errors.As(err, &re) || re.Code != protocol.KeySetNotAllowed {
		t.Fatalf("a viewer promoting itself: %v", err)
	}
	p3, err := step(p2, f.V3Leave)
	if err != nil || len(p3.Keys) != 1 {
		t.Fatalf("a viewer leaving: %v %+v", err, p3)
	}
}

// The key set chain with access and groups (SPEC §34.4), shared with the
// Swift verifier: the signature covers the bytes, and the new fields decode.
func TestKeySetAccessChain(t *testing.T) {
	v1 := load(t, "keyset.json")
	raw, err := os.ReadFile("../../../protocol/fixtures/signing/keyset-access.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		V2, V3Leave, V3LeaveDropsGroups protocol.Signed
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	kr, _ := NewKeyring([]protocol.AdminKey{{KeyID: v1.KeyID, PublicKey: v1.PublicKey}})
	p1, err := kr.VerifyKeySet(v1.Signed)
	if err != nil {
		t.Fatal(err)
	}
	step := func(cur protocol.KeySetPayload, s protocol.Signed) (protocol.KeySetPayload, error) {
		kr, err := NewKeyring(cur.Keys)
		if err != nil {
			return cur, err
		}
		p, err := kr.VerifyKeySet(s)
		if err != nil {
			return cur, err
		}
		return p, protocol.CheckKeySet(cur, p, s.KeyID)
	}
	p2, err := step(p1, f.V2)
	if err != nil {
		t.Fatal(err)
	}
	const viewer = "f910a1a5d3f655e65094e1d1281bf262"
	k, _ := protocol.AccessOf(p2.Keys, p2.Groups, viewer)
	if len(p2.Groups) != 1 || p2.Groups[0].ID != "lab" || !k.Customised() || k.Role != protocol.RoleViewer {
		t.Fatalf("v2: %+v %+v", p2.Groups, k)
	}
	if ok, _ := k.AllowsCommand(protocol.KindReboot, nil, p2.Groups[0].Machines[0]); !ok {
		t.Error("cmd.power on the group")
	}
	if ok, why := k.AllowsCommand(protocol.KindReboot, nil, "01JM0000000000000000OTHER1"); ok || why != protocol.RejectAccess {
		t.Errorf("cmd.power elsewhere: %v %s", ok, why)
	}
	if _, err := step(p2, f.V3Leave); err != nil {
		t.Fatalf("leaving, groups kept: %v", err)
	}
	var re *protocol.KeySetRuleError
	if _, err := step(p2, f.V3LeaveDropsGroups); !errors.As(err, &re) || re.Code != protocol.KeySetNotAllowed {
		t.Fatalf("leaving, groups dropped: %v", err)
	}
}

// Vault record signatures (SPEC §34.2): Go builds the same signed bytes as
// the Swift vault, and the fixture's signatures verify.
func TestVaultRecordSignatures(t *testing.T) {
	raw, err := os.ReadFile("../../../protocol/fixtures/vault/record-signatures.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		VaultID       string `json:"vaultId"`
		KeyGeneration int    `json:"keyGeneration"`
		KeyID         string `json:"keyId"`
		PublicKey     string `json:"publicKey"`
		Records       []struct {
			Record      protocol.VaultRecordSig `json:"record"`
			SignedBytes string                  `json:"signedBytes"`
		} `json:"records"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	kr, err := NewKeyring([]protocol.AdminKey{{KeyID: f.KeyID, PublicKey: f.PublicKey}})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range f.Records {
		b := r.Record.SignedBytes(f.VaultID, f.KeyGeneration)
		if string(b) != r.SignedBytes {
			t.Fatalf("signed bytes:\n%s\nfixture:\n%s", b, r.SignedBytes)
		}
		s := protocol.Signed{Payload: base64.StdEncoding.EncodeToString(b), KeyID: r.Record.UpdatedBy, Signature: r.Record.Sig}
		if _, err := kr.Verify(s); err != nil {
			t.Fatalf("%s: %v", r.Record.ID, err)
		}
		r.Record.Revision++
		s.Payload = base64.StdEncoding.EncodeToString(r.Record.SignedBytes(f.VaultID, f.KeyGeneration))
		if _, err := kr.Verify(s); err == nil {
			t.Fatal("a changed revision still verifies")
		}
	}
}
