package signing

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
)

// VerificationCodeType starts the bytes a verification code is derived from.
const VerificationCodeType = "paddock.verify.v1"

// VerificationCode is the 6-digit code a device waiting for approval shows
// next to its key, and an owner's device shows for the same key before
// approving it (SPEC §34.2, "Adding a device"). If the hub (or anything
// between) swapped the key, the two codes differ.
//
// Definition (fixture protocol/fixtures/roles/verification-codes.json):
// SHA-256 over "paddock.verify.v1\n" + hubId + "\n" + the 65-byte X9.63
// public key; the first 8 bytes as a big-endian unsigned integer, mod
// 1,000,000, as 6 decimal digits with leading zeros. Apps show it as
// "123 456". "" when the key isn't base64 of 65 bytes.
//
// Apps compute it themselves from the public key the hub lists (the key the
// signed set will contain), never from the hub's own verificationCode field.
func VerificationCode(hubID, publicKeyB64 string) string {
	raw, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil || len(raw) != 65 {
		return ""
	}
	h := sha256.New()
	h.Write([]byte(VerificationCodeType + "\n" + hubID + "\n"))
	h.Write(raw)
	sum := h.Sum(nil)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint64(sum[:8])%1_000_000)
}
