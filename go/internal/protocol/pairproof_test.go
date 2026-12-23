package protocol

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The pairing proof's message and signature match the shared fixture (the
// Swift package checks the same file).
func TestPairProofFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(fixturesDir, "signing", "pair-proof.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ PublicKey, Code, Message, Proof string }
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if string(PairProofMessage(f.Code)) != f.Message {
		t.Fatalf("message %q", PairProofMessage(f.Code))
	}
	pk, _ := base64.StdEncoding.DecodeString(f.PublicKey)
	x, y := elliptic.Unmarshal(elliptic.P256(), pk) //nolint:staticcheck // X9.63 point, as on the wire
	sig, _ := base64.StdEncoding.DecodeString(f.Proof)
	sum := sha256.Sum256([]byte(f.Message))
	if x == nil || !ecdsa.VerifyASN1(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, sum[:], sig) {
		t.Fatal("fixture proof doesn't verify")
	}
}
