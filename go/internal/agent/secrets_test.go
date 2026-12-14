//go:build !readonly

package agent

import (
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

type sealed struct {
	target protocol.SecretTarget
	ct     string
}

// sealFor encrypts value to the agent's published key, as the admin app does.
func sealFor(t *testing.T, a *Agent, kemName, hub, machine, name string, version int64, value string) sealed {
	t.Helper()
	var pub string
	for _, k := range a.secrets.publicKeys() {
		if k.KEM == kemName {
			pub = k.Key
		}
	}
	kem, aead, _ := secretKEM(kemName)
	raw, _ := base64.StdEncoding.DecodeString(pub)
	pk, err := kem.NewPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := hpke.Seal(pk, hpke.HKDFSHA256(), aead, protocol.SecretInfo(hub, machine, name, version), []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(ct)
	return sealed{protocol.SecretTarget{MachineID: machine, KEM: kemName, Digest: base64.StdEncoding.EncodeToString(sum[:])},
		base64.StdEncoding.EncodeToString(ct)}
}

// secretBundle: the payload; ct is M1's ciphertext.
type testBundle struct {
	p  protocol.SecretPayload
	ct string
}

func secretBundle(name string, version int64, mine sealed, others ...protocol.SecretTarget) testBundle {
	return testBundle{protocol.SecretPayload{T: protocol.SecretPayloadType, HubID: "hub_1", Name: name, Version: version,
		IssuedAt: time.Now().UTC(), Targets: append([]protocol.SecretTarget{mine.target}, others...)}, mine.ct}
}

func readSecret(t *testing.T, a *Agent, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(a.Paths.SecretsDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestMachineSecrets(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	a.initSecrets()
	if a.secrets == nil || len(a.secrets.publicKeys()) != 2 {
		t.Fatal("keys not created")
	}
	ctx := context.Background()
	apply := func(b testBundle) {
		a.secrets.apply(ctx, []protocol.SecretDelivery{{Bundle: s.sign(b.p), Ciphertext: b.ct}}, time.Now())
	}

	// Both suites decrypt; another machine's entry in the same bundle is ignored.
	other := protocol.SecretTarget{MachineID: "M2", KEM: protocol.SecretKEMX25519, Digest: "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="}
	apply(secretBundle("db-password", 1, sealFor(t, a, protocol.SecretKEMXWing, "hub_1", "M1", "db-password", 1, "s3cret"), other))
	if got := readSecret(t, a, "db-password"); got != "s3cret" {
		t.Fatalf("value %q", got)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(filepath.Join(a.Paths.SecretsDir, "db-password"))
		if fi.Mode().Perm() != 0o400 {
			t.Fatalf("mode %v", fi.Mode())
		}
	}
	env := secretBundle("api.env", 1, sealFor(t, a, protocol.SecretKEMX25519, "hub_1", "M1", "api.env", 1, `to"k$en`))
	env.p.Format, env.p.EnvName = protocol.SecretFormatEnv, "API_TOKEN"
	apply(env)
	if got := readSecret(t, a, "api.env"); got != "API_TOKEN=\"to\\\"k\\$en\"\n" {
		t.Fatalf("env %q", got)
	}

	// Refused: an older version, another hub, an unknown signer, a
	// ciphertext made for another name (moved by the hub).
	apply(secretBundle("db-password", 2, sealFor(t, a, protocol.SecretKEMXWing, "hub_1", "M1", "db-password", 2, "v2")))
	apply(secretBundle("db-password", 1, sealFor(t, a, protocol.SecretKEMXWing, "hub_1", "M1", "db-password", 1, "rollback")))
	wrongHub := secretBundle("db-password", 3, sealFor(t, a, protocol.SecretKEMXWing, "hub_2", "M1", "db-password", 3, "x"))
	wrongHub.p.HubID = "hub_2"
	apply(wrongHub)
	forged := secretBundle("db-password", 4, sealFor(t, a, protocol.SecretKEMXWing, "hub_1", "M1", "db-password", 4, "x"))
	a.secrets.apply(ctx, []protocol.SecretDelivery{{Bundle: newSigner().sign(forged.p), Ciphertext: forged.ct}}, time.Now())
	// The hub swaps in its own ciphertext (it knows the agent's public key):
	// the signed digest doesn't match.
	signedV3 := secretBundle("db-password", 3, sealFor(t, a, protocol.SecretKEMXWing, "hub_1", "M1", "db-password", 3, "admin value"))
	hubMade := sealFor(t, a, protocol.SecretKEMXWing, "hub_1", "M1", "db-password", 3, "hub value")
	a.secrets.apply(ctx, []protocol.SecretDelivery{{Bundle: s.sign(signedV3.p), Ciphertext: hubMade.ct}}, time.Now())
	if got := readSecret(t, a, "db-password"); got != "v2" {
		t.Fatalf("after refused bundles: %q", got)
	}
	a.secrets.apply(ctx, []protocol.SecretDelivery{{Bundle: s.sign(signedV3.p), Ciphertext: signedV3.ct}}, time.Now())
	if got := readSecret(t, a, "db-password"); got != "admin value" {
		t.Fatalf("v3 not applied after the swapped one: %q", got)
	}
	moved := secretBundle("other", 5, sealFor(t, a, protocol.SecretKEMXWing, "hub_1", "M1", "db-password", 5, "x"))
	apply(moved)
	for _, st := range a.secrets.statuses() {
		if st.Name == "other" && st.Error == "" {
			t.Fatal("a ciphertext sealed for another name decrypted")
		}
	}

	// After a reboot (secrets dir cleared), restore writes it again.
	os.RemoveAll(a.Paths.SecretsDir)
	b, _ := openSecrets(a)
	a.secrets = b
	b.restore(ctx, time.Now())
	if got := readSecret(t, a, "db-password"); got != "admin value" {
		t.Fatalf("restored %q", got)
	}

	// A signed removal deletes the file; the hub can't bring it back.
	rm := secretBundle("db-password", 6, sealed{target: protocol.SecretTarget{MachineID: "M1"}})
	rm.p.Remove = true
	apply(rm)
	if _, err := os.Stat(filepath.Join(a.Paths.SecretsDir, "db-password")); !os.IsNotExist(err) {
		t.Fatal("not removed")
	}
	apply(secretBundle("db-password", 2, sealFor(t, a, protocol.SecretKEMXWing, "hub_1", "M1", "db-password", 2, "v2")))
	if _, err := os.Stat(filepath.Join(a.Paths.SecretsDir, "db-password")); !os.IsNotExist(err) {
		t.Fatal("a removed secret came back from an old bundle")
	}

	var inv protocol.Inventory
	a.decorateInventory(&inv)
	if len(inv.SecretKeys) != 2 || len(inv.Secrets) != 3 {
		t.Fatalf("inventory %+v", inv.Secrets)
	}
}

func TestEnvLineRefusesMultiline(t *testing.T) {
	if _, err := envLine("A", []byte("x\ny")); err == nil {
		t.Fatal("multi-line value accepted")
	}
}

// Ciphertexts sealed by the Swift app (protocol/fixtures/secrets/sealed.json)
// open with Go's crypto/hpke for both suites.
func TestSwiftSealedVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../protocol/fixtures/secrets/sealed.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		HubID, MachineID, Name, Value string
		Version                       int64
		Keys                          map[string]map[string]string
		Ciphertexts                   map[string]string
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, kemName := range secretKEMs {
		kem, aead, _ := secretKEM(kemName)
		sk, _ := base64.StdEncoding.DecodeString(v.Keys[kemName]["privateKey"])
		k, err := kem.NewPrivateKey(sk)
		if err != nil {
			t.Fatal(err)
		}
		ct, _ := base64.StdEncoding.DecodeString(v.Ciphertexts[kemName])
		pt, err := hpke.Open(k, hpke.HKDFSHA256(), aead, protocol.SecretInfo(v.HubID, v.MachineID, v.Name, v.Version), ct)
		if err != nil || string(pt) != v.Value {
			t.Fatalf("%s: %q %v", kemName, pt, err)
		}
	}
}
