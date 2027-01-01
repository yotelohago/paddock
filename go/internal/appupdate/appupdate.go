// Package appupdate is the reference verifier for the signed manifests the
// Paddock apps update themselves from: paddock-update.json and its detached
// signature paddock-update.json.sig, attached to every release
// (protocol/schema/update-manifest.schema.json, update-signature.schema.json).
//
// The apps carry their own implementations; all of them, and this one, run
// every case in protocol/fixtures/update/cases.json and must agree on each
// result. Nothing in the paddock binary uses this package.
package appupdate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// SignedPrefix comes before the manifest's exact bytes in the signed message,
// so a signature over anything else can never pass for a manifest signature.
const SignedPrefix = "paddock-update-manifest-v1\n"

// Result of Verify. The names are the expect values of cases.json.
type Result string

const (
	OK             Result = "ok"
	BadSignature   Result = "badSignature"
	UnknownKey     Result = "unknownKey"
	Malformed      Result = "malformed"
	NewerFormat    Result = "newerFormat"
	TagMismatch    Result = "tagMismatch"
	BadAssetName   Result = "badAssetName"
	DuplicateAsset Result = "duplicateAsset"
	NotNewer       Result = "notNewer"
	NoAsset        Result = "noAsset"
)

// MaxAssetSize is the largest installer a manifest may announce (2 GiB).
const MaxAssetSize = 2 << 30

// Key is a trusted manifest key: keyId and the raw 32-byte Ed25519 public
// key in standard base64 (the shape of protocol/fixtures/update/test-key.json).
type Key struct {
	KeyID     string `json:"keyId"`
	PublicKey string `json:"publicKey"`
}

// Manifest is a verified paddock-update.json.
type Manifest struct {
	Format   int     `json:"format"`
	Product  string  `json:"product"`
	Version  string  `json:"version"`
	Tag      string  `json:"tag"`
	Released string  `json:"released,omitempty"`
	Assets   []Asset `json:"assets"`
}

// Asset is one installer of a release.
type Asset struct {
	Name     string `json:"name"`
	Platform string `json:"platform"`
	Arch     string `json:"arch"`
	Kind     string `json:"kind"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
}

// KeyID is the lowercase hex of the first 8 bytes of SHA-256(raw public key).
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// SignedMessage is what a manifest signature covers.
func SignedMessage(manifest []byte) []byte {
	return append([]byte(SignedPrefix), manifest...)
}

var (
	versionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)
	sha256RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ExpectedName is the only name an asset of this platform, arch and kind may
// have in a release of version v; false for any other combination, which a
// manifest may list (a later installer) and this format ignores.
func ExpectedName(v, platform, arch, kind string) (string, bool) {
	switch {
	case platform == "macos" && arch == "universal" && kind == "dmg":
		return "Paddock-" + v + ".dmg", true
	case platform == "windows" && arch == "x64" && kind == "msi":
		return "Paddock-" + v + "-windows-x64.msi", true
	case platform == "linux" && (arch == "x64" || arch == "arm64") && (kind == "deb" || kind == "rpm"):
		return "Paddock-" + v + "-linux-" + arch + "." + kind, true
	case platform == "android" && arch == "universal" && kind == "apk":
		return "Paddock-" + v + "-android-universal.apk", true
	}
	return "", false
}

// Verify checks a manifest and its signature file, in the order of the
// contract (the first failure is the result), and picks this device's asset.
func Verify(manifest, signature []byte, keys []Key, current, platform, arch, kind string) (Result, *Manifest, *Asset) {
	if r := verifySignature(manifest, signature, keys); r != OK {
		return r, nil, nil
	}
	m, r := parse(manifest)
	if r != OK {
		return r, nil, nil
	}
	if !IsNewer(m.Version, current) {
		return NotNewer, m, nil
	}
	for i := range m.Assets {
		if a := &m.Assets[i]; a.Platform == platform && a.Arch == arch && a.Kind == kind {
			return OK, m, a
		}
	}
	return NoAsset, m, nil
}

// verifySignature: the signature file's shape, the key, then Ed25519 over
// SignedMessage. Never falls back to another key or an unsigned manifest.
func verifySignature(manifest, signature []byte, keys []Key) Result {
	var sig map[string]json.RawMessage
	if json.Unmarshal(signature, &sig) != nil {
		return BadSignature
	}
	if n, ok := integer(sig["format"]); !ok || n != 1 {
		return BadSignature
	}
	if alg, ok := str(sig["algorithm"]); !ok || alg != "ed25519" {
		return BadSignature
	}
	keyID, ok := str(sig["keyId"])
	if !ok {
		return UnknownKey
	}
	var pub ed25519.PublicKey
	for _, k := range keys {
		if k.KeyID == keyID {
			raw, err := base64.StdEncoding.Strict().DecodeString(k.PublicKey)
			if err != nil || len(raw) != ed25519.PublicKeySize || KeyID(raw) != keyID {
				return UnknownKey // a broken entry in the trusted list trusts nothing
			}
			pub = raw
			break
		}
	}
	if pub == nil {
		return UnknownKey
	}
	b64, ok := str(sig["signature"])
	if !ok {
		return BadSignature
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil || len(raw) != ed25519.SignatureSize || strings.ContainsAny(b64, "\r\n") {
		return BadSignature
	}
	if !ed25519.Verify(pub, SignedMessage(manifest), raw) {
		return BadSignature
	}
	return OK
}

// parse runs checks 2 to 6. The format is read before anything else, so a
// newer format may change every other field. Assets: an entry whose
// platform, arch and kind aren't one of the seven known combinations is
// ignored entirely (a later release may add installers without breaking
// older apps); each entry must still be a JSON object. For the known ones,
// every size and sha256 comes first (malformed), then every name
// (badAssetName), then duplicates.
func parse(data []byte) (*Manifest, Result) {
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil || top == nil {
		return nil, Malformed
	}
	format, ok := integer(top["format"])
	switch {
	case ok && format > 1:
		return nil, NewerFormat
	case !ok || format != 1:
		return nil, Malformed
	}
	m := &Manifest{Format: 1}
	var okP, okV, okT bool
	m.Product, okP = str(top["product"])
	m.Version, okV = str(top["version"])
	m.Tag, okT = str(top["tag"])
	if !okP || !okV || m.Product != "paddock" || !versionRE.MatchString(m.Version) {
		return nil, Malformed
	}
	if raw, present := top["released"]; present {
		m.Released, _ = str(raw) // informational: never checked
	}
	if !okT || m.Tag != "v"+m.Version {
		return nil, TagMismatch
	}
	var assets []map[string]json.RawMessage
	if json.Unmarshal(top["assets"], &assets) != nil || assets == nil {
		return nil, Malformed
	}
	var named []bool
	for _, f := range assets {
		if f == nil {
			return nil, Malformed
		}
		var a Asset
		var okP, okA, okK, okS, okN bool
		a.Platform, okP = str(f["platform"])
		a.Arch, okA = str(f["arch"])
		a.Kind, okK = str(f["kind"])
		if _, known := ExpectedName(m.Version, a.Platform, a.Arch, a.Kind); !okP || !okA || !okK || !known {
			continue // not an installer this format knows: ignored, not validated
		}
		a.Size, okS = integer(f["size"])
		a.SHA256, _ = str(f["sha256"])
		if !okS || a.Size < 1 || a.Size > MaxAssetSize || !sha256RE.MatchString(a.SHA256) {
			return nil, Malformed
		}
		a.Name, okN = str(f["name"])
		m.Assets = append(m.Assets, a)
		named = append(named, okN)
	}
	for i, a := range m.Assets {
		if want, _ := ExpectedName(m.Version, a.Platform, a.Arch, a.Kind); !named[i] || a.Name != want {
			return nil, BadAssetName
		}
	}
	seen := map[[3]string]bool{}
	for _, a := range m.Assets {
		k := [3]string{a.Platform, a.Arch, a.Kind}
		if seen[k] {
			return nil, DuplicateAsset
		}
		seen[k] = true
	}
	if m.Assets == nil {
		m.Assets = []Asset{}
	}
	return m, OK
}

// str reads a JSON string; false for anything else (absent, null, a number…).
func str(raw json.RawMessage) (string, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var s string
	return s, json.Unmarshal(raw, &s) == nil
}

// integer reads a JSON integer written without a fraction or exponent.
func integer(raw json.RawMessage) (int64, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.ContainsAny(raw, ".eE") {
		return 0, false
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	return n, err == nil
}

// IsNewer reports whether version a sorts after version b: X.Y.Z compared
// numerically, a pre-release before its release, and pre-releases compared
// identifier by identifier (numeric ones numerically and before alphanumeric
// ones, which compare in ASCII order; a shorter list sorts first when the rest
// is equal). b is the running version and is read leniently (a part that isn't
// a number counts as 0).
func IsNewer(a, b string) bool {
	return compare(a, b) > 0
}

func compare(a, b string) int {
	am, ap, _ := strings.Cut(a, "-")
	bm, bp, _ := strings.Cut(b, "-")
	x, y := core(am), core(bm)
	for i := range x {
		if c := compareNumeric(x[i], y[i]); c != 0 {
			return c
		}
	}
	aPre, bPre := strings.Contains(a, "-"), strings.Contains(b, "-")
	switch {
	case !aPre && !bPre:
		return 0
	case !aPre:
		return 1
	case !bPre:
		return -1
	}
	xs, ys := strings.Split(ap, "."), strings.Split(bp, ".")
	for i := 0; i < len(xs) && i < len(ys); i++ {
		xn, yn := numeric(xs[i]), numeric(ys[i])
		var c int
		switch {
		case xn && yn:
			c = compareNumeric(xs[i], ys[i])
		case xn:
			c = -1
		case yn:
			c = 1
		default:
			c = strings.Compare(xs[i], ys[i])
		}
		if c != 0 {
			return c
		}
	}
	return len(xs) - len(ys)
}

// core is X.Y.Z as three digit strings; missing or non-numeric parts are "0".
func core(s string) [3]string {
	out := [3]string{"0", "0", "0"}
	for i, p := range strings.SplitN(s, ".", 3) {
		if numeric(p) {
			out[i] = p
		}
	}
	return out
}

func numeric(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// compareNumeric compares two digit strings of any length as numbers.
func compareNumeric(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(a, b)
}
