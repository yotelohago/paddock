// Package auth handles token generation/verification and admin authentication.
// Admin auth sits behind the Admin interface so OIDC can replace it later.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/public"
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
	// Resolve returns who is calling and what the hub serves them:
	// ErrUnauthorized for no or a bad credential, any other error when the
	// caller couldn't be looked up (a database error, a cancelled request).
	// Callers must treat an error as "no one", never as the static token.
	Resolve(r *http.Request) (Principal, error)
}

// ErrUnauthorized: no credential, or one the hub doesn't accept.
var ErrUnauthorized = errors.New("unauthorized")

// Kind is what kind of credential a caller used. There is no default that
// means "the hub owner": a Principal that wasn't resolved is KindNone.
type Kind uint8

const (
	KindNone   Kind = iota // not authenticated (the zero value)
	KindStatic             // the static PADDOCK_ADMIN_TOKEN: the hub owner's credential
	KindDevice             // a paired admin device's ad_ token (KeyID is set)
)

// Principal is an authenticated admin caller (SPEC §34.2).
type Principal struct {
	Kind  Kind
	Actor string // for audit logs
	KeyID string // the device's admin key (KindDevice only)
	// TokenID: the device's admin token id (KindDevice only).
	TokenID string
	// Scopes the hub serves this caller, derived from its key's role in the
	// latest signed key set (never from anything the caller sends).
	Scopes []string
	// Pending: a paired device waiting for approval. It may only see what
	// its waiting screen needs (its own status and the hub's id) and
	// decline itself; every other admin endpoint refuses it.
	Pending bool
	// Role and Access of the device's key in the latest signed key set
	// (SPEC §34.4; KindDevice only), access with groups resolved: which
	// machines each scope reaches. Access nil: the role's preset, every
	// machine.
	Role   string
	Access []protocol.AccessGrant
}

// Rights is what the caller may do (the static token: an owner's).
func (p Principal) Rights() protocol.KeyAccess {
	switch {
	case p.Kind == KindStatic:
		return protocol.KeyAccess{Role: protocol.RoleOwner}
	case p.Kind != KindDevice || p.Pending || p.Role == "":
		return protocol.KeyAccess{Role: noRole}
	}
	return protocol.KeyAccess{Role: p.Role, Access: p.Access}
}

// noRole is no role at all (no preset, no rights): a caller without a key
// in the signed set.
const noRole = "-"

// Machines is the machines whose data the caller sees under hub scope
// scope (SPEC §34.4): none without the scope.
func (p Principal) Machines(scope string) protocol.MachineSet {
	if !p.Has(scope) {
		return protocol.MachineSet{IDs: map[string]bool{}}
	}
	return p.Rights().ScopeMachines(scope)
}

// Sees reports whether the caller sees machine id's data under scope.
func (p Principal) Sees(scope, id string) bool { return p.Machines(scope).Has(id) }

// Allows reports whether the caller has permission perm on machine id
// (hub-wide permissions ignore id).
func (p Principal) Allows(perm, id string) bool {
	if p.Kind == KindNone || p.Pending {
		return false
	}
	ok, _ := p.Rights().Allows(perm, id)
	return ok
}

// Static reports whether the caller used the static admin token.
func (p Principal) Static() bool { return p.Kind == KindStatic }

// Device returns the caller's admin key id, if it is a paired device.
func (p Principal) Device() (keyID string, ok bool) {
	return p.KeyID, p.Kind == KindDevice && p.KeyID != ""
}

// Has reports whether the caller has scope.
func (p Principal) Has(scope string) bool {
	if p.Kind == KindNone {
		return false
	}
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

// Resolve: the static token is the hub owner's credential: every scope.
func (a *StaticAdmin) Resolve(r *http.Request) (Principal, error) {
	actor, ok := a.Authenticate(r)
	if !ok {
		return Principal{}, ErrUnauthorized
	}
	return Principal{Kind: KindStatic, Actor: actor, Scopes: protocol.HubScopes}, nil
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
		RetireOlderAdminTokens(ctx context.Context, id string, now time.Time) (int64, error)
	}
	Static *StaticAdmin // nil when PADDOCK_ADMIN_TOKEN is unset
	// Now stamps the tokens a newer one retires (nil: time.Now).
	Now func() time.Time
	// current: device tokens used since the hub started, whose key's older
	// tokens are already retired.
	current sync.Map
}

func (a *Tokens) Resolve(r *http.Request) (Principal, error) {
	// The static token is a development/bootstrap shortcut: never accepted
	// from the internet (public mode), only from LAN, VPN and tailnet.
	if a.Static != nil && !public.FromPublic(r) {
		if p, err := a.Static.Resolve(r); err == nil {
			p.Actor = "static admin token"
			return p, nil
		}
	}
	id, secret, ok := ParseToken(PrefixAdmin, BearerToken(r))
	if !ok {
		return Principal{}, ErrUnauthorized
	}
	tok, err := a.Store.GetAdminToken(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return Principal{}, ErrUnauthorized
	case err != nil:
		return Principal{}, fmt.Errorf("admin token: %w", err)
	case tok.RevokedAt != nil || !Verify(tok.TokenRecord, secret):
		return Principal{}, ErrUnauthorized
	case tok.KeyID == "":
		return Principal{}, errors.New("admin token: no admin key")
	}
	a.retireOlder(r.Context(), tok)
	return Principal{Kind: KindDevice, Actor: fmt.Sprintf("admin key %s", tok.KeyID[:min(8, len(tok.KeyID))]), KeyID: tok.KeyID,
		TokenID: tok.ID, Scopes: tok.Scopes, Pending: !tok.Approved, Role: tok.Role, Access: tok.Access}, nil
}

// retireOlder ends the key's tokens issued before tok, the first time tok
// is used (SPEC §4.1: a device that paired again keeps one working token).
// Only a token whose secret verified gets here; it runs once per token while
// the hub runs, and again on the next use if the database refused.
func (a *Tokens) retireOlder(ctx context.Context, tok store.AdminToken) {
	if _, done := a.current.Load(tok.ID); done {
		return
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	n, err := a.Store.RetireOlderAdminTokens(ctx, tok.ID, now())
	if err != nil {
		slog.Warn("admin token: couldn't end the device's older tokens; trying on its next request", "err", err)
		return
	}
	a.current.Store(tok.ID, struct{}{})
	if n > 0 {
		slog.Info("admin device paired again: its older tokens ended", "keyId", tok.KeyID, "tokens", n)
	}
}

// crockford excludes I, L, O, U so codes are easy to read aloud and type.
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewPairingCode returns a one-time code and the record to store (only a salted
// hash of its secret half). Format "SSSS-SSSS-PPPP-PPPP": S = 40 random bits,
// P = PinPart(S, the hub key fingerprint), so the admin app can refuse a hub
// (or interceptor) whose TLS key doesn't match before sending anything.
// Without TLS (fingerprint "") the code is just "SSSS-SSSS".
func NewPairingCode(fingerprint string) (string, store.TokenRecord) {
	secret := encode40(randBytes(5))
	code := secret[:4] + "-" + secret[4:]
	if fingerprint != "" {
		p := PinPart(secret, fingerprint)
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

// pinInfo is the HMAC message prefix of a pairing code's pin half.
const pinInfo = "paddock.pairing.pin.v2\n"

// PinPart is a pairing code's 8-character pin half: the first 40 bits of
// HMAC-SHA256 keyed with the code's secret half (its 8 normalized Crockford
// characters, ASCII) over "paddock.pairing.pin.v2\n" + the hub key's
// fingerprint (64 lowercase hex characters), in Crockford base32. It is
// fresh for every code and can't be computed without the secret half, so an
// interceptor can't grind a key to match it ahead of time: the hub's
// fingerprint is public and lives for years, a pairing secret 15 minutes.
// Fixture: protocol/fixtures/tls/pairing-pins.json. "" for a bad fingerprint.
func PinPart(secret, fingerprint string) string {
	fp := tlsNormalize(fingerprint)
	if raw, err := hex.DecodeString(fp); err != nil || len(raw) != sha256.Size {
		return ""
	}
	m := hmac.New(sha256.New, []byte(NormalizeCode(secret)))
	m.Write([]byte(pinInfo + fp))
	return encode40(m.Sum(nil)[:5])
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
