// Package auth handles token generation/verification and admin authentication.
// Admin auth sits behind the Admin interface so OIDC can replace it later.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"github.com/yotelohago/paddock/go/internal/hub/public"
	"net/http"
	"strings"

	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

const (
	PrefixAgent      = "at_"
	PrefixEnrollment = "et_"
	PrefixAdmin      = "ad_"
	PrefixMCP        = "mt_" // LLM access (SPEC §20), read-only scopes
	PrefixNotify     = "nt_" // notification API: POST /api/v1/notify only
)

// NewToken returns a plaintext token "<prefix><id>.<secret>" (secret = 32 random
// bytes) and the record to persist (salted SHA-256 of the secret; the plaintext is never stored).
func NewToken(prefix string) (string, store.TokenRecord) {
	idb := randBytes(6)
	secret := base64.RawURLEncoding.EncodeToString(randBytes(32))
	salt := randBytes(16)
	rec := store.TokenRecord{ID: hex.EncodeToString(idb), Salt: salt, Hash: hash(salt, secret)}
	return prefix + rec.ID + "." + secret, rec
}

// ParseToken splits a plaintext token into its lookup id and secret.
func ParseToken(prefix, token string) (id, secret string, ok bool) {
	rest, found := strings.CutPrefix(token, prefix)
	if !found {
		return "", "", false
	}
	id, secret, ok = strings.Cut(rest, ".")
	return id, secret, ok && id != "" && secret != ""
}

// Verify checks a secret against a stored record in constant time.
func Verify(rec store.TokenRecord, secret string) bool {
	return subtle.ConstantTimeCompare(hash(rec.Salt, secret), rec.Hash) == 1
}

func hash(salt []byte, secret string) []byte {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(secret))
	return h.Sum(nil)
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// BearerToken extracts the token from "Authorization: Bearer <t>".
func BearerToken(r *http.Request) string {
	v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

// Admin authenticates admin API requests.
type Admin interface {
	// Authenticate returns the actor name for audit logs.
	Authenticate(r *http.Request) (actor string, ok bool)
	// Principal returns who is calling and what the hub serves them.
	Principal(r *http.Request) (Principal, bool)
}

// Principal is an authenticated admin caller (SPEC §34.2).
type Principal struct {
	Actor string // for audit logs
	KeyID string // the device's admin key ("" for the static token)
	// Scopes the hub serves this caller, derived from its key's role in the
	// latest signed key set (never from anything the caller sends).
	Scopes []string
	// Pending: a paired device waiting for approval. It may only see what
	// its waiting screen needs (its own status and the hub's id) and
	// decline itself; every other admin endpoint refuses it.
	Pending bool
}

// Has reports whether the caller has scope.
func (p Principal) Has(scope string) bool {
	for _, s := range p.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// StaticAdmin is v1 auth: one shared admin token (PADDOCK_ADMIN_TOKEN). Only its hash is kept.
type StaticAdmin struct{ sum [32]byte }

func NewStaticAdmin(token string) *StaticAdmin {
	return &StaticAdmin{sum: sha256.Sum256([]byte(token))}
}

// Principal: the static token is the hub owner's credential: every scope.
func (a *StaticAdmin) Principal(r *http.Request) (Principal, bool) {
	actor, ok := a.Authenticate(r)
	if !ok {
		return Principal{}, false
	}
	return Principal{Actor: actor, Scopes: protocol.HubScopes}, true
}

func (a *StaticAdmin) Authenticate(r *http.Request) (string, bool) {
	t := BearerToken(r)
	if t == "" {
		return "", false
	}
	got := sha256.Sum256([]byte(t))
	if subtle.ConstantTimeCompare(got[:], a.sum[:]) != 1 {
		return "", false
	}
	return "admin", true
}

// Tokens authenticates paired admin devices (ad_ tokens), and the static
// PADDOCK_ADMIN_TOKEN when it is configured (development/bootstrap).
type Tokens struct {
	Store interface {
		GetAdminToken(ctx context.Context, id string) (store.AdminToken, error)
	}
	Static *StaticAdmin // nil when PADDOCK_ADMIN_TOKEN is unset
}

func (a *Tokens) Authenticate(r *http.Request) (string, bool) {
	p, ok := a.Principal(r)
	return p.Actor, ok
}

func (a *Tokens) Principal(r *http.Request) (Principal, bool) {
	// The static token is a development/bootstrap shortcut: never accepted
	// from the internet (public mode), only from LAN, VPN and tailnet.
	if a.Static != nil && !public.FromPublic(r) {
		if p, ok := a.Static.Principal(r); ok {
			p.Actor = "static admin token"
			return p, true
		}
	}
	id, secret, ok := ParseToken(PrefixAdmin, BearerToken(r))
	if !ok {
		return Principal{}, false
	}
	tok, err := a.Store.GetAdminToken(r.Context(), id)
	if err != nil || tok.RevokedAt != nil || !Verify(tok.TokenRecord, secret) {
		return Principal{}, false
	}
	return Principal{Actor: fmt.Sprintf("admin key %s", tok.KeyID[:min(8, len(tok.KeyID))]), KeyID: tok.KeyID, Scopes: tok.Scopes, Pending: !tok.Approved}, true
}

// crockford excludes I, L, O, U so codes are easy to read aloud and type.
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewPairingCode returns a one-time code and the record to store (only a salted
// hash of its secret half). Format "SSSS-SSSS-PPPP-PPPP": S = 40 random bits,
// P = the first 40 bits of the hub key fingerprint, so the admin app can refuse a
// hub (or interceptor) whose TLS key doesn't match before sending anything.
// Without TLS (fingerprint "") the code is just "SSSS-SSSS".
func NewPairingCode(fingerprint string) (string, store.TokenRecord) {
	secret := encode40(randBytes(5))
	code := secret[:4] + "-" + secret[4:]
	if fingerprint != "" {
		p := PinPart(fingerprint)
		code += "-" + p[:4] + "-" + p[4:]
	}
	salt := randBytes(16)
	return code, store.TokenRecord{ID: hex.EncodeToString(randBytes(6)), Salt: salt, Hash: hash(salt, secret)}
}

// encode40 encodes 5 bytes as 8 Crockford base32 characters.
func encode40(b []byte) string {
	var v uint64
	for _, x := range b[:5] {
		v = v<<8 | uint64(x)
	}
	out := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		out[i] = crockford[v&31]
		v >>= 5
	}
	return string(out)
}

// PinPart is the 8-character code half derived from a hub key fingerprint.
func PinPart(fingerprint string) string {
	raw, err := hex.DecodeString(tlsNormalize(fingerprint))
	if err != nil || len(raw) < 5 {
		return ""
	}
	return encode40(raw[:5])
}

func tlsNormalize(fp string) string {
	fp = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(fp)), "sha256:")
	return strings.NewReplacer(" ", "", ":", "").Replace(fp)
}

// NormalizeCode uppercases, drops separators and maps look-alikes (O→0, I/L→1).
func NormalizeCode(code string) string {
	r := strings.NewReplacer("-", "", " ", "", "O", "0", "I", "1", "L", "1", "U", "V")
	return r.Replace(strings.ToUpper(strings.TrimSpace(code)))
}

// SplitCode returns the secret and pin halves of a typed code.
func SplitCode(code string) (secret, pin string) {
	n := NormalizeCode(code)
	if len(n) >= 16 {
		return n[:8], n[8:16]
	}
	return n, ""
}

// VerifyCode checks a typed code's secret half against a stored pairing record.
func VerifyCode(rec store.TokenRecord, code string) bool {
	secret, _ := SplitCode(code)
	return subtle.ConstantTimeCompare(hash(rec.Salt, secret), rec.Hash) == 1
}
