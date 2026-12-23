// Package signing verifies admin-signed command batches and cancels (SPEC §10).
// Admin keys are P-256; public keys travel as base64 of the 65-byte X9.63 point;
// signatures are DER ECDSA over SHA-256 of the exact payload bytes.
package signing

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

var (
	ErrUnknownKey   = errors.New("unknown admin key")
	ErrBadSignature = errors.New("signature does not verify")
	ErrMalformed    = errors.New("malformed signed payload")
	ErrWrongType    = errors.New("payload type mismatch")
)

// ParsePublicKey decodes a base64 X9.63 uncompressed P-256 public key.
func ParsePublicKey(b64 string) (*ecdsa.PublicKey, []byte, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, nil, fmt.Errorf("public key: %w", err)
	}
	// crypto/ecdh validates the point is on the curve.
	if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
		return nil, nil, fmt.Errorf("public key: %w", err)
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(raw[1:33]), Y: new(big.Int).SetBytes(raw[33:65])}, raw, nil
}

// KeyID is hex of the first 16 bytes of SHA-256 over the raw 65-byte key.
func KeyID(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}

// Keyring maps key ids to trusted public keys.
type Keyring map[string]*ecdsa.PublicKey

// NewKeyring parses admin keys, checking each keyId matches its key.
func NewKeyring(keys []protocol.AdminKey) (Keyring, error) {
	kr := Keyring{}
	for _, k := range keys {
		pub, raw, err := ParsePublicKey(k.PublicKey)
		if err != nil {
			return nil, err
		}
		if id := KeyID(raw); id != k.KeyID {
			return nil, fmt.Errorf("key id %s does not match its public key (%s)", k.KeyID, id)
		}
		kr[k.KeyID] = pub
	}
	return kr, nil
}

// Verify checks the signature and returns the exact signed payload bytes.
func (kr Keyring) Verify(s protocol.Signed) ([]byte, error) {
	pub, ok := kr[s.KeyID]
	if !ok {
		return nil, ErrUnknownKey
	}
	payload, err := base64.StdEncoding.DecodeString(s.Payload)
	if err != nil {
		return nil, ErrMalformed
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil {
		return nil, ErrMalformed
	}
	sum := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(pub, sum[:], sig) {
		return nil, ErrBadSignature
	}
	return payload, nil
}

// VerifyBatch verifies and decodes a signed batch.
func (kr Keyring) VerifyBatch(s protocol.Signed) (protocol.BatchPayload, error) {
	var p protocol.BatchPayload
	raw, err := kr.Verify(s)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, ErrMalformed
	}
	if p.T != protocol.BatchPayloadType {
		return p, ErrWrongType
	}
	if p.BatchID == "" || len(p.Targets) == 0 || p.Kind == "" || p.TimeoutSec < 1 || p.ExpiresAt.Before(p.IssuedAt) {
		return p, ErrMalformed
	}
	return p, nil
}

// VerifyCancel verifies and decodes a signed cancel.
func (kr Keyring) VerifyCancel(s protocol.Signed) (protocol.CancelPayload, error) {
	var p protocol.CancelPayload
	raw, err := kr.Verify(s)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, ErrMalformed
	}
	if p.T != protocol.CancelPayloadType {
		return p, ErrWrongType
	}
	return p, nil
}

// VerifyBackup verifies and decodes a signed backup request. Callers check
// the hub id, the window, the signer's role, the request id and the
// passphrase digest.
func (kr Keyring) VerifyBackup(s protocol.Signed) (protocol.BackupPayload, error) {
	var p protocol.BackupPayload
	raw, err := kr.Verify(s)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, ErrMalformed
	}
	if p.T != protocol.BackupPayloadType {
		return p, ErrWrongType
	}
	if p.HubID == "" || p.RequestID == "" || p.PassphraseSHA256 == "" || p.ExpiresAt.Before(p.IssuedAt) {
		return p, ErrMalformed
	}
	return p, nil
}

// VerifyKeySet verifies and decodes a signed admin key set. It checks the
// shape only; callers check the hub id and that the version is newer.
func (kr Keyring) VerifyKeySet(s protocol.Signed) (protocol.KeySetPayload, error) {
	var p protocol.KeySetPayload
	raw, err := kr.Verify(s)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, ErrMalformed
	}
	if p.T != protocol.KeySetPayloadType {
		return p, ErrWrongType
	}
	if p.HubID == "" || p.Version < 1 || len(p.Keys) == 0 {
		return p, ErrMalformed
	}
	seen := map[string]bool{}
	for _, k := range p.Keys {
		if seen[k.KeyID] {
			return p, ErrMalformed
		}
		seen[k.KeyID] = true
	}
	if _, err := NewKeyring(p.Keys); err != nil {
		return p, ErrMalformed
	}
	return p, nil
}

// ClockSkew is tolerated on issuedAt (SPEC §10).
const ClockSkew = 5 * time.Minute

// MaxLifetime caps expiresAt − issuedAt of a signed batch or cancel (SPEC
// §10: 10 minutes, or up to the offline queue's TTL). A longer one is
// malformed: a leaked or recorded signature must not stay usable for long,
// and replay entries are kept only until expiry.
const MaxLifetime = 24 * time.Hour

// CheckWindow reports expired / not-yet-valid payloads, and ones valid for
// longer than MaxLifetime (malformed).
func CheckWindow(issued, expires, now time.Time) string {
	switch {
	case expires.Before(issued) || expires.Sub(issued) > MaxLifetime:
		return protocol.RejectMalformed
	case now.After(expires):
		return protocol.RejectExpired
	case now.Add(ClockSkew).Before(issued):
		return protocol.RejectNotYetValid
	}
	return ""
}

// VerifySecret verifies and decodes a signed machine-secret bundle (SPEC
// §26). Callers check the hub id, the target and that the version is newer.
func (kr Keyring) VerifySecret(s protocol.Signed) (protocol.SecretPayload, error) {
	var p protocol.SecretPayload
	raw, err := kr.Verify(s)
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, ErrMalformed
	}
	if p.T != protocol.SecretPayloadType {
		return p, ErrWrongType
	}
	if p.Validate() != nil {
		return p, ErrMalformed
	}
	return p, nil
}
