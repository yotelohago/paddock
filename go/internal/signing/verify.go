package signing

import (
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
)

// VerificationCodeType starts the bytes a verification code is derived from.
const VerificationCodeType = "paddock.verify.v1"

// VerificationCode is the code a device waiting for approval shows next to
// its key, and an owner's device shows for the same key before approving it
// (SPEC §34.2, "Adding a device"). If the hub (or anything between) swapped
// the key, the two codes differ. It is 64 bits long so a hub can't grind a
// key of its own until the codes match (a 6-digit code falls in seconds).
//
// Definition (fixture protocol/fixtures/roles/verification-codes.json):
// SHA-256 over "paddock.verify.v1\n" + hubId + "\n" + the public key in DER
// (SubjectPublicKeyInfo, 91 bytes for P-256); the first 8 bytes as 16
// uppercase hex characters. Apps show it in four groups,
// "7F3A-91C2-04BE-D6E5". "" when the key isn't base64 of a 65-byte X9.63
// P-256 point.
//
// Apps compute it themselves from the public key the hub lists (the key the
// signed set will contain), never from the hub's own verificationCode field.
func VerificationCode(hubID, publicKeyB64 string) string {
	raw, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil || len(raw) != 65 {
		return ""
	}
	pub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	h := sha256.New()
	h.Write([]byte(VerificationCodeType + "\n" + hubID + "\n"))
	h.Write(der)
	return strings.ToUpper(fmt.Sprintf("%x", h.Sum(nil)[:8]))
}

// VerificationCodeDisplay groups a code for people: "7F3A-91C2-04BE-D6E5".
func VerificationCodeDisplay(code string) string {
	if len(code) != 16 {
		return code
	}
	return code[0:4] + "-" + code[4:8] + "-" + code[8:12] + "-" + code[12:16]
}
