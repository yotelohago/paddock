package appupdate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// The fixtures in protocol/fixtures/update are made by buildFixtures, and
// TestFixturesUpToDate fails when the files on disk differ from what it makes
// (Ed25519 signatures are deterministic, so regenerating is byte-identical).
// After changing buildFixtures:
//
//	PADDOCK_WRITE_FIXTURES=1 go test ./internal/appupdate -run '^TestFixturesUpToDate$'
const fixtureDir = "../../../protocol/fixtures/update"

// Test vectors: every fixture key is derived from a public phrase, so anyone
// can regenerate the fixtures. No release build ever trusts these keys.
const (
	testSeedPhrase  = "paddock update manifest TEST key, never trusted by release builds" // secret-scan:allow
	otherSeedPhrase = "paddock update manifest OTHER key, never trusted by anything"      // secret-scan:allow
	releaseKeyID    = "1abac081d6ed2fab"                                                  // the real release key: must never sign a fixture
)

func seedKey(phrase string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(phrase))
	return ed25519.NewKeyFromSeed(seed[:])
}

// Case is one row of cases.json.
type Case struct {
	Name           string `json:"name"`
	Manifest       string `json:"manifest"`
	Signature      string `json:"signature"`
	CurrentVersion string `json:"currentVersion"`
	Platform       string `json:"platform"`
	Arch           string `json:"arch"`
	Kind           string `json:"kind"`
	Expect         Result `json:"expect"`
	Asset          string `json:"asset,omitempty"`
	Note           string `json:"note"`
}

type caseFile struct {
	About       string   `json:"about"`
	TrustedKeys []string `json:"trustedKeys"`
	Cases       []Case   `json:"cases"`
}

// obj is a JSON object that keeps its key order, so fixtures read naturally.
type obj []kv
type kv struct {
	k string
	v any
}

func o(pairs ...any) obj {
	var out obj
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, kv{pairs[i].(string), pairs[i+1]})
	}
	return out
}

func (x obj) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, e := range x {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(e.k)
		b.Write(k)
		b.WriteByte(':')
		v, err := json.Marshal(e.v)
		if err != nil {
			return nil, err
		}
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// set returns a copy with key k set to v (appended when absent).
func (x obj) set(k string, v any) obj {
	out := append(obj{}, x...)
	for i := range out {
		if out[i].k == k {
			out[i].v = v
			return out
		}
	}
	return append(out, kv{k, v})
}

// del returns a copy without key k.
func (x obj) del(k string) obj {
	var out obj
	for _, e := range x {
		if e.k != k {
			out = append(out, e)
		}
	}
	return out
}

func pretty(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}

// fakeSHA is a stable, obviously made-up digest for an installer name.
func fakeSHA(name string) string {
	s := sha256.Sum256([]byte("fixture installer " + name))
	return hex.EncodeToString(s[:])
}

func asset(name, platform, arch, kind string, size int64) obj {
	return o("name", name, "platform", platform, "arch", arch, "kind", kind, "size", size, "sha256", fakeSHA(name))
}

// allAssets is the seven installers every release carries.
func allAssets(v string) []obj {
	p := "Paddock-" + v
	return []obj{
		asset(p+".dmg", "macos", "universal", "dmg", 57022983),
		asset(p+"-windows-x64.msi", "windows", "x64", "msi", 38797312),
		asset(p+"-linux-x64.deb", "linux", "x64", "deb", 30412288),
		asset(p+"-linux-x64.rpm", "linux", "x64", "rpm", 30523392),
		asset(p+"-linux-arm64.deb", "linux", "arm64", "deb", 28966912),
		asset(p+"-linux-arm64.rpm", "linux", "arm64", "rpm", 29075456),
		asset(p+"-android-universal.apk", "android", "universal", "apk", 24117248),
	}
}

func manifest(v string, assets []obj) obj {
	return o("format", 1, "product", "paddock", "version", v, "tag", "v"+v, "released", "2027-01-02T10:00:00Z", "assets", assets)
}

// replaced returns a copy of the list with item i replaced.
func replaced(list []obj, i int, a obj) []obj {
	out := append([]obj{}, list...)
	out[i] = a
	return out
}

type fixtureSet struct {
	files map[string][]byte
	cases []Case
	test  ed25519.PrivateKey
	other ed25519.PrivateKey
}

func (f *fixtureSet) add(name string, data []byte) string {
	if _, dup := f.files[name]; dup {
		panic("fixture written twice: " + name)
	}
	f.files[name] = data
	return name
}

func sigFile(keyID string, sig []byte) obj {
	return o("format", 1, "keyId", keyID, "algorithm", "ed25519", "signature", base64.StdEncoding.EncodeToString(sig))
}

// signed writes name.json and its valid signature name.json.sig.
func (f *fixtureSet) signed(name string, m any) string {
	var data []byte
	if raw, ok := m.([]byte); ok {
		data = raw
	} else {
		data = pretty(m)
	}
	f.add(name+".json", data)
	pub := f.test.Public().(ed25519.PublicKey)
	f.add(name+".json.sig", pretty(sigFile(KeyID(pub), ed25519.Sign(f.test, SignedMessage(data)))))
	return name + ".json"
}

func (f *fixtureSet) c(name, manifest, sig, current, platform, arch, kind string, expect Result, asset, note string) {
	f.cases = append(f.cases, Case{name, manifest, sig, current, platform, arch, kind, expect, asset, note})
}

// buildFixtures makes every file in protocol/fixtures/update except README.md.
func buildFixtures() *fixtureSet {
	f := &fixtureSet{files: map[string][]byte{}, test: seedKey(testSeedPhrase), other: seedKey(otherSeedPhrase)}
	testPub := f.test.Public().(ed25519.PublicKey)
	otherPub := f.other.Public().(ed25519.PublicKey)
	testID, otherID := KeyID(testPub), KeyID(otherPub)
	f.add("test-key.json", pretty(o("keyId", testID, "publicKey", base64.StdEncoding.EncodeToString(testPub))))

	const v, cur = "0.8.0-beta.5", "0.8.0-beta.4"
	base := manifest(v, allAssets(v))
	rel := f.signed("release", base)
	relData := f.files[rel]
	relSig := rel + ".sig"

	// Step 8: the seven installers, each picked by platform, arch and kind.
	for _, a := range allAssets(v) {
		get := func(k string) string {
			for _, e := range a {
				if e.k == k {
					return e.v.(string)
				}
			}
			return ""
		}
		p, ar, k, n := get("platform"), get("arch"), get("kind"), get("name")
		f.c("ok-"+p+"-"+ar+"-"+k, rel, relSig, cur, p, ar, k, OK, n, "a signed release with all seven installers: this device's one")
	}
	f.c("noAsset-windows-arm64", rel, relSig, cur, "windows", "arm64", "msi", NoAsset, "", "no installer for this platform, arch and kind")
	f.c("noAsset-macos-arm64", rel, relSig, cur, "macos", "arm64", "dmg", NoAsset, "", "the Mac installer is universal: asking for arm64 finds nothing")
	f.c("ok-from-older-release", rel, relSig, "0.7.2", "macos", "universal", "dmg", OK, "Paddock-"+v+".dmg", "a pre-release of a newer version is newer than an older release")

	// Step 1: the signature.
	sign := func(key ed25519.PrivateKey, msg []byte) []byte { return ed25519.Sign(key, msg) }
	good := sign(f.test, SignedMessage(relData))
	f.c("badSignature-tampered-byte", f.add("release.tampered.json", bytes.Replace(relData, []byte("57022983"), []byte("57022984"), 1)),
		relSig, cur, "macos", "universal", "dmg", BadSignature, "", "one digit of the DMG's size changed after signing")
	f.c("badSignature-tampered-newline", f.add("release.newline.json", append(append([]byte{}, relData...), '\n')),
		relSig, cur, "macos", "universal", "dmg", BadSignature, "", "an extra newline after signing: the signature covers the exact bytes, never a re-serialization")
	f.c("badSignature-wrong-key", rel, f.add("release.wrong-key.sig", pretty(sigFile(testID, sign(f.other, SignedMessage(relData))))),
		cur, "macos", "universal", "dmg", BadSignature, "", "the trusted keyId, but made with another key")
	f.c("unknownKey-other-key", rel, f.add("release.other-key.sig", pretty(sigFile(otherID, sign(f.other, SignedMessage(relData))))),
		cur, "macos", "universal", "dmg", UnknownKey, "", "a valid signature by a key nobody trusts")
	f.c("unknownKey-release-key-id", rel, f.add("release.release-key-id.sig", pretty(sigFile(releaseKeyID, good))),
		cur, "macos", "universal", "dmg", UnknownKey, "", "names the real release key, which the test trust list doesn't hold: no fallback to another key")
	upper := []byte(testID)
	for i, ch := range upper {
		if ch >= 'a' && ch <= 'f' {
			upper[i] = ch - 'a' + 'A'
		}
	}
	f.c("unknownKey-uppercase-id", rel, f.add("release.uppercase-id.sig", pretty(sigFile(string(upper), good))),
		cur, "macos", "universal", "dmg", UnknownKey, "", "keyIds match exactly: upper-case hex is another id")
	f.c("badSignature-no-prefix", rel, f.add("release.no-prefix.sig", pretty(sigFile(testID, sign(f.test, relData)))),
		cur, "macos", "universal", "dmg", BadSignature, "", "signed without the paddock-update-manifest-v1 prefix")
	f.c("badSignature-short", rel, f.add("release.short.sig", pretty(sigFile(testID, good[:63]))),
		cur, "macos", "universal", "dmg", BadSignature, "", "a 63-byte signature")
	f.c("badSignature-long", rel, f.add("release.long.sig", pretty(sigFile(testID, append(append([]byte{}, good...), 0)))),
		cur, "macos", "universal", "dmg", BadSignature, "", "a 65-byte signature (a valid one with a zero byte after it)")
	f.c("badSignature-not-base64", rel, f.add("release.not-base64.sig", pretty(sigFile(testID, nil).set("signature", "not base64!"))),
		cur, "macos", "universal", "dmg", BadSignature, "", "the signature isn't base64")
	f.c("badSignature-algorithm", rel, f.add("release.algorithm.sig", pretty(sigFile(testID, good).set("algorithm", "ed448"))),
		cur, "macos", "universal", "dmg", BadSignature, "", "another algorithm, with an otherwise valid signature")
	f.c("badSignature-algorithm-case", rel, f.add("release.algorithm-case.sig", pretty(sigFile(testID, good).set("algorithm", "Ed25519"))),
		cur, "macos", "universal", "dmg", BadSignature, "", "the algorithm name is exactly \"ed25519\"")
	f.c("badSignature-sig-format-2", rel, f.add("release.sig-format-2.sig", pretty(sigFile(testID, good).set("format", 2))),
		cur, "macos", "universal", "dmg", BadSignature, "", "a signature file format this app doesn't know")
	f.c("badSignature-sig-not-json", rel, f.add("release.sig-not-json.sig", []byte(base64.StdEncoding.EncodeToString(good)+"\n")),
		cur, "macos", "universal", "dmg", BadSignature, "", "a bare base64 signature, not the JSON signature file")
	f.c("badSignature-sig-empty", rel, f.add("release.sig-empty.sig", []byte{}),
		cur, "macos", "universal", "dmg", BadSignature, "", "an empty signature file")
	old := f.signed("older", manifest("0.8.0-beta.3", allAssets("0.8.0-beta.3")))
	f.c("badSignature-other-manifest", rel, old+".sig", cur, "macos", "universal", "dmg", BadSignature, "",
		"a valid signature, but of another release's manifest")
	f.c("notNewer-replayed-old", old, old+".sig", cur, "macos", "universal", "dmg", NotNewer, "",
		"an old release's genuine manifest replayed: older than the running app")

	// Step 2: JSON.
	f.c("malformed-truncated", f.signed("truncated", relData[:len(relData)/2]), "truncated.json.sig", cur, "macos", "universal", "dmg", Malformed, "",
		"signed, but cut off half way: not JSON")
	f.c("malformed-not-object", f.signed("array", pretty([]obj{base})), "array.json.sig", cur, "macos", "universal", "dmg", Malformed, "",
		"valid JSON, but an array instead of an object")
	f.c("malformed-not-json", f.signed("text", []byte("Paddock 0.8.0-beta.5\n")), "text.json.sig", cur, "macos", "universal", "dmg", Malformed, "",
		"plain text")

	// Step 3: format.
	f.c("newerFormat", f.signed("format-2", o("format", 2, "release", o("version", "2.0.0"))), "format-2.json.sig", cur, "macos", "universal", "dmg", NewerFormat, "",
		"format 2 may change every other field: read format first, before product, version or assets")
	f.c("malformed-format-0", f.signed("format-0", base.set("format", 0)), "format-0.json.sig", cur, "macos", "universal", "dmg", Malformed, "", "format 0")
	f.c("malformed-format-string", f.signed("format-string", base.set("format", "1")), "format-string.json.sig", cur, "macos", "universal", "dmg", Malformed, "",
		"format is the number 1, not the string \"1\"")
	f.c("malformed-format-missing", f.signed("format-missing", base.del("format")), "format-missing.json.sig", cur, "macos", "universal", "dmg", Malformed, "", "no format")

	// Step 4: product and version.
	f.c("malformed-product", f.signed("product", base.set("product", "paddock-enterprise")), "product.json.sig", cur, "macos", "universal", "dmg", Malformed, "", "another product")
	f.c("malformed-product-missing", f.signed("product-missing", base.del("product")), "product-missing.json.sig", cur, "macos", "universal", "dmg", Malformed, "", "no product")
	for _, bad := range []struct{ file, version, note string }{
		{"version-short", "0.8", "two parts"},
		{"version-v", "v0.8.0-beta.5", "a leading v (that belongs in the tag)"},
		{"version-empty-pre", "0.8.0-", "an empty pre-release"},
		{"version-build", "0.8.0+build.5", "build metadata isn't allowed"},
		{"version-digits", "٠.٨.٠", "the digits are ASCII 0-9 only (these are Arabic-Indic digits)"},
	} {
		m := manifest(bad.version, allAssets(bad.version))
		f.c("malformed-"+bad.file, f.signed(bad.file, m), bad.file+".json.sig", cur, "macos", "universal", "dmg", Malformed, "", bad.note)
	}
	f.c("malformed-version-number", f.signed("version-number", base.set("version", 8)), "version-number.json.sig", cur, "macos", "universal", "dmg", Malformed, "",
		"version is a string")

	// Step 5: tag.
	f.c("tagMismatch-no-v", f.signed("tag-no-v", base.set("tag", v)), "tag-no-v.json.sig", cur, "macos", "universal", "dmg", TagMismatch, "", "the tag is \"v\" + version")
	f.c("tagMismatch-other", f.signed("tag-other", base.set("tag", "v0.8.0-beta.6")), "tag-other.json.sig", cur, "macos", "universal", "dmg", TagMismatch, "",
		"the tag of another release")
	f.c("tagMismatch-before-names", f.signed("tag-and-name", base.set("tag", "v0.8.0-beta.6").set("assets", replaced(allAssets(v), 0, asset("Paddock-0.8.0-beta.6.dmg", "macos", "universal", "dmg", 57022983)))),
		"tag-and-name.json.sig", cur, "macos", "universal", "dmg", TagMismatch, "", "the tag is checked before the asset names")

	// Step 6: assets. Entries outside the seven known platform+arch+kind
	// combinations are ignored; for the known ones sizes and hashes first
	// (malformed), then names (badAssetName), then duplicates.
	mac := func(a obj) obj { return base.set("assets", replaced(allAssets(v), 0, a)) }
	p := "Paddock-" + v
	for _, bad := range []struct {
		file   string
		a      obj
		expect Result
		note   string
	}{
		{"name-suffix", asset(p+"-macos-universal.dmg", "macos", "universal", "dmg", 57022983), BadAssetName, "the Mac DMG is named Paddock-V.dmg, nothing else"},
		{"name-old-version", asset("Paddock-0.8.0-beta.4.dmg", "macos", "universal", "dmg", 57022983), BadAssetName, "another version's name"},
		{"name-case", asset("paddock-"+v+".dmg", "macos", "universal", "dmg", 57022983), BadAssetName, "names are case-sensitive"},
		{"name-path", asset("../"+p+".dmg", "macos", "universal", "dmg", 57022983), BadAssetName, "a path separator in the name"},
		{"name-folder", asset("Updates/"+p+".dmg", "macos", "universal", "dmg", 57022983), BadAssetName, "a folder in the name"},
		{"name-backslash", asset("..\\"+p+".dmg", "macos", "universal", "dmg", 57022983), BadAssetName, "a Windows path separator in the name"},
		{"name-missing", asset(p+".dmg", "macos", "universal", "dmg", 57022983).del("name"), BadAssetName, "a known installer without a name"},
		{"name-number", asset(p+".dmg", "macos", "universal", "dmg", 57022983).set("name", 7), BadAssetName, "a known installer whose name isn't a string"},
		{"size-zero", asset(p+".dmg", "macos", "universal", "dmg", 0), Malformed, "size 0"},
		{"size-negative", asset(p+".dmg", "macos", "universal", "dmg", -1), Malformed, "a negative size"},
		{"size-over", asset(p+".dmg", "macos", "universal", "dmg", MaxAssetSize+1), Malformed, "one byte over 2 GiB"},
		{"size-string", asset(p+".dmg", "macos", "universal", "dmg", 1).set("size", "57022983"), Malformed, "size is a number"},
		{"size-fraction", asset(p+".dmg", "macos", "universal", "dmg", 1).set("size", json.Number("57022983.5")), Malformed, "size is a whole number"},
		{"size-missing", asset(p+".dmg", "macos", "universal", "dmg", 1).del("size"), Malformed, "no size"},
		{"sha256-uppercase", asset(p+".dmg", "macos", "universal", "dmg", 57022983).set("sha256", "A"+fakeSHA(p)[1:]), Malformed, "sha256 is lower-case hex"},
		{"sha256-short", asset(p+".dmg", "macos", "universal", "dmg", 57022983).set("sha256", fakeSHA(p)[1:]), Malformed, "63 hex digits"},
		{"sha256-missing", asset(p+".dmg", "macos", "universal", "dmg", 57022983).del("sha256"), Malformed, "no sha256"},
	} {
		f.c(string(bad.expect)+"-"+bad.file, f.signed(bad.file, mac(bad.a)), bad.file+".json.sig", cur, "macos", "universal", "dmg", bad.expect, "", bad.note)
	}
	f.c("badAssetName-other-asset", "name-suffix.json", "name-suffix.json.sig", cur, "linux", "x64", "deb", BadAssetName, "",
		"one bad name rejects the whole manifest, even for a device whose own installer is named right")
	sw := allAssets(v)
	sw[2], sw[4] = asset(p+"-linux-arm64.deb", "linux", "x64", "deb", 30412288), asset(p+"-linux-x64.deb", "linux", "arm64", "deb", 28966912)
	f.c("badAssetName-swapped", f.signed("name-swapped", base.set("assets", sw)), "name-swapped.json.sig", cur, "linux", "x64", "deb", BadAssetName, "",
		"the x64 and arm64 .deb names swapped: a name belongs to its platform, arch and kind")
	f.c("badAssetName-before-notNewer", "name-path.json", "name-path.json.sig", v, "macos", "universal", "dmg", BadAssetName, "",
		"asset checks come before the version comparison")
	// Installers this format doesn't know (a later release's) are ignored
	// entirely, so adding one never breaks older apps.
	plus := func(extra ...obj) []obj { return append(allAssets(v), extra...) }
	for _, ig := range []struct {
		file  string
		extra []obj
		note  string
	}{
		{"ignored-windows-arm64", plus(asset(p+"-windows-arm64.msi", "windows", "arm64", "msi", 39845888)),
			"a Windows arm64 installer, which this format doesn't know: ignored"},
		{"ignored-unknown-kind", plus(asset(p+".pkg", "macos", "universal", "pkg", 57022983)), "a Mac .pkg (a kind this format doesn't know): ignored"},
		{"ignored-unknown-platform", plus(asset(p+"-ios-universal.ipa", "ios", "universal", "ipa", 41943040)), "a platform this format doesn't know: ignored"},
		{"ignored-unknown-arch", plus(asset(p+"-linux-riscv64.deb", "linux", "riscv64", "deb", 27262976)), "an arch this format doesn't know: ignored"},
		{"ignored-unshipped-combination", plus(asset(p+"-macos-arm64.dmg", "macos", "arm64", "dmg", 41943040)),
			"known platform, arch and kind values, but not one of the seven combinations: ignored"},
		{"ignored-not-validated", plus(o("name", "../"+p+"-windows-arm64.msi", "platform", "windows", "arch", "arm64", "kind", "msi", "size", "big"),
			o("name", "../"+p+"-windows-arm64.msi", "platform", "windows", "arch", "arm64", "kind", "msi", "size", -1)),
			"an ignored entry isn't validated at all: a path in its name, a bad size, no sha256, listed twice"},
		{"ignored-incomplete", plus(o("name", p+"-notes.txt", "size", 1200), asset(p+"-x.dmg", "macos", "universal", "dmg", 1).set("platform", 1)),
			"entries without a platform, arch and kind as strings aren't a known combination: ignored"},
		{"ignored-platform-case", plus(asset(p+".dmg", "MacOS", "universal", "dmg", 1).set("sha256", fakeSHA("another dmg"))),
			"values are case-sensitive: \"MacOS\" isn't macos, so this entry is ignored, not a duplicate"},
	} {
		f.c("ok-"+ig.file, f.signed(ig.file, base.set("assets", ig.extra)), ig.file+".json.sig", cur, "macos", "universal", "dmg", OK, p+".dmg", ig.note)
	}
	f.c("ok-ignored-windows-arm64-linux", "ignored-windows-arm64.json", "ignored-windows-arm64.json.sig", cur, "linux", "arm64", "rpm", OK, p+"-linux-arm64.rpm",
		"another device still gets its own installer")
	f.c("noAsset-ignored-windows-arm64", "ignored-windows-arm64.json", "ignored-windows-arm64.json.sig", cur, "windows", "arm64", "msi", NoAsset, "",
		"an ignored entry is never picked, even by a device that asks for that combination")
	f.c("badAssetName-beside-ignored", f.signed("ignored-and-bad-name", base.set("assets", append(replaced(allAssets(v), 1, asset(p+"-win-x64.msi", "windows", "x64", "msi", 38797312)),
		asset(p+"-windows-arm64.msi", "windows", "arm64", "msi", 39845888)))), "ignored-and-bad-name.json.sig", cur, "macos", "universal", "dmg", BadAssetName, "",
		"an ignored installer beside a wrongly named known one: the known one still rejects the manifest")
	f.c("malformed-asset-not-object", f.signed("asset-not-object", base.set("assets", []any{allAssets(v)[0], p + "-windows-arm64.msi"})), "asset-not-object.json.sig",
		cur, "macos", "universal", "dmg", Malformed, "", "every entry of assets is an object")
	f.c("malformed-asset-null", f.signed("asset-null", base.set("assets", []any{allAssets(v)[0], nil})), "asset-null.json.sig",
		cur, "macos", "universal", "dmg", Malformed, "", "a null entry in assets")
	f.c("malformed-assets-missing", f.signed("assets-missing", base.del("assets")), "assets-missing.json.sig", cur, "macos", "universal", "dmg", Malformed, "", "no assets")
	f.c("malformed-assets-object", f.signed("assets-object", base.set("assets", o("macos", allAssets(v)[0]))), "assets-object.json.sig", cur, "macos", "universal", "dmg", Malformed, "",
		"assets is a list")
	f.c("duplicateAsset", f.signed("duplicate", base.set("assets", append(allAssets(v), allAssets(v)[0]))), "duplicate.json.sig", cur, "macos", "universal", "dmg", DuplicateAsset, "",
		"the DMG listed twice")
	dl := append(allAssets(v), asset(p+"-linux-arm64.rpm", "linux", "arm64", "rpm", 1).set("sha256", fakeSHA("another rpm")))
	f.c("duplicateAsset-other-device", f.signed("duplicate-rpm", base.set("assets", dl)), "duplicate-rpm.json.sig", cur, "macos", "universal", "dmg", DuplicateAsset, "",
		"two different arm64 .rpm files: rejected even for a Mac")
	f.c("duplicateAsset-before-notNewer", "duplicate.json", "duplicate.json.sig", v, "macos", "universal", "dmg", DuplicateAsset, "",
		"duplicates are checked before the version comparison")

	// Unknown fields are ignored; the URL is always built from the tag and name.
	extra := base.set("notes", "Fixes and improvements.").set("minimumVersion", "0.1.0").
		set("assets", replaced(allAssets(v), 0, allAssets(v)[0].set("url", "https://example.com/Paddock.dmg").set("signedBy", "alex")))
	f.c("ok-unknown-fields", f.signed("unknown-fields", extra), "unknown-fields.json.sig", cur, "macos", "universal", "dmg", OK, p+".dmg",
		"unknown fields, even a url, are ignored: apps build the download URL from the tag and the name")
	f.c("ok-released-missing", f.signed("released-missing", base.del("released")), "released-missing.json.sig", cur, "macos", "universal", "dmg", OK, p+".dmg",
		"released is informational and not checked")
	f.c("ok-size-max", f.signed("size-max", mac(asset(p+".dmg", "macos", "universal", "dmg", MaxAssetSize))), "size-max.json.sig", cur, "macos", "universal", "dmg", OK, p+".dmg",
		"exactly 2 GiB is allowed")
	macOnly := f.signed("mac-only", base.set("assets", allAssets(v)[:1]))
	f.c("ok-mac-only", macOnly, macOnly+".sig", cur, "macos", "universal", "dmg", OK, p+".dmg", "a release with only the Mac installer")
	f.c("noAsset-mac-only", macOnly, macOnly+".sig", cur, "linux", "x64", "deb", NoAsset, "", "a release with only the Mac installer, asked for from Linux")
	f.c("noAsset-empty", f.signed("no-assets", base.set("assets", []obj{})), "no-assets.json.sig", cur, "macos", "universal", "dmg", NoAsset, "", "an empty asset list")

	// Step 7: versions.
	f.c("notNewer-same", rel, relSig, v, "macos", "universal", "dmg", NotNewer, "", "the running version")
	f.c("notNewer-release-running", rel, relSig, "0.8.0", "macos", "universal", "dmg", NotNewer, "", "a pre-release sorts before its release")
	f.c("notNewer-newer-running", rel, relSig, "1.0.0", "macos", "universal", "dmg", NotNewer, "", "the running app is newer")
	f.c("notNewer-before-noAsset", rel, relSig, v, "windows", "arm64", "msi", NotNewer, "", "the version comparison comes before picking the asset")
	for _, mv := range []string{"1.2.3-beta.2", "1.2.3-beta.10", "1.2.3-rc.1", "1.2.3", "0.10.0"} {
		f.signed("v"+mv, manifest(mv, allAssets(mv)))
	}
	for _, t := range []struct {
		manifest, current string
		expect            Result
		note              string
	}{
		{"1.2.3-beta.10", "1.2.3-beta.2", OK, "pre-release numbers compare as numbers: beta.10 is after beta.2"},
		{"1.2.3-beta.2", "1.2.3-beta.10", NotNewer, "beta.2 is before beta.10"},
		{"1.2.3", "1.2.3-beta.10", OK, "the release is after its pre-releases"},
		{"1.2.3-beta.10", "1.2.3", NotNewer, "a pre-release is before its release"},
		{"1.2.3", "1.2.3", NotNewer, "the same version"},
		{"1.2.3-rc.1", "1.2.3-beta.10", OK, "non-numeric parts compare in ASCII order: rc after beta"},
		{"1.2.3-beta.10", "1.2.3-rc.1", NotNewer, "beta before rc"},
		{"1.2.3-beta.2", "1.2.2", OK, "a pre-release of a later version is after an earlier release"},
		{"1.2.3", "1.2.4-beta.1", NotNewer, "an earlier release is before a later pre-release"},
		{"0.10.0", "0.9.9", OK, "X.Y.Z compare as numbers: 10 is after 9"},
	} {
		name := "v" + t.manifest + ".json"
		want := ""
		if t.expect == OK {
			want = "Paddock-" + t.manifest + ".dmg"
		}
		f.c(string(t.expect)+"-"+t.manifest+"-over-"+t.current, name, name+".sig", t.current, "macos", "universal", "dmg", t.expect, want, t.note)
	}

	about := "Conformance cases for signed app updates (format 1): every implementation of the update check runs every case " +
		"and must get exactly its expect (and, for ok, its asset). Every case trusts exactly the keys in trustedKeys, the fixture " +
		"TEST key, which no release build ever trusts. See README.md."
	f.add("cases.json", pretty(caseFile{About: about, TrustedKeys: []string{"test-key.json"}, Cases: f.cases}))
	return f
}

func TestFixturesUpToDate(t *testing.T) {
	f := buildFixtures()
	if os.Getenv("PADDOCK_WRITE_FIXTURES") == "1" {
		old, _ := filepath.Glob(filepath.Join(fixtureDir, "*"))
		for _, p := range old {
			if filepath.Base(p) != "README.md" {
				os.Remove(p)
			}
		}
		os.MkdirAll(fixtureDir, 0o755)
		for name, data := range f.files {
			if err := os.WriteFile(filepath.Join(fixtureDir, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	onDisk, _ := filepath.Glob(filepath.Join(fixtureDir, "*"))
	var extra []string
	for _, p := range onDisk {
		name := filepath.Base(p)
		if name == "README.md" {
			continue
		}
		want, ok := f.files[name]
		if !ok {
			extra = append(extra, name)
			continue
		}
		got, _ := os.ReadFile(p)
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from what buildFixtures makes: regenerate with PADDOCK_WRITE_FIXTURES=1", name)
		}
	}
	for name := range f.files {
		if _, err := os.Stat(filepath.Join(fixtureDir, name)); err != nil {
			t.Errorf("%s is missing: regenerate with PADDOCK_WRITE_FIXTURES=1", name)
		}
	}
	sort.Strings(extra)
	for _, name := range extra {
		t.Errorf("%s isn't made by buildFixtures", name)
	}
	if _, err := os.Stat(filepath.Join(fixtureDir, "README.md")); err != nil {
		t.Error("README.md is missing")
	}
}

// TestCases runs every case of cases.json from the files on disk.
func TestCases(t *testing.T) {
	var cf caseFile
	data, err := os.ReadFile(filepath.Join(fixtureDir, "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &cf); err != nil {
		t.Fatal(err)
	}
	var keys []Key
	for _, name := range cf.TrustedKeys {
		var k Key
		b, err := os.ReadFile(filepath.Join(fixtureDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &k); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	seen := map[Result]bool{}
	names := map[string]bool{}
	for _, c := range cf.Cases {
		if names[c.Name] {
			t.Errorf("case %s appears twice", c.Name)
		}
		names[c.Name] = true
		seen[c.Expect] = true
		m, err1 := os.ReadFile(filepath.Join(fixtureDir, c.Manifest))
		s, err2 := os.ReadFile(filepath.Join(fixtureDir, c.Signature))
		if err1 != nil || err2 != nil {
			t.Errorf("%s: %v %v", c.Name, err1, err2)
			continue
		}
		r, man, a := Verify(m, s, keys, c.CurrentVersion, c.Platform, c.Arch, c.Kind)
		if r != c.Expect {
			t.Errorf("%s: got %s, want %s (%s)", c.Name, r, c.Expect, c.Note)
			continue
		}
		if r == OK {
			if a == nil || man == nil || a.Name != c.Asset {
				t.Errorf("%s: got asset %v, want %s", c.Name, a, c.Asset)
			}
		} else if c.Asset != "" {
			t.Errorf("%s: only ok cases name an asset", c.Name)
		}
	}
	for _, r := range []Result{OK, BadSignature, UnknownKey, Malformed, NewerFormat, TagMismatch, BadAssetName, DuplicateAsset, NotNewer, NoAsset} {
		if !seen[r] {
			t.Errorf("no case expects %s", r)
		}
	}
	// Without the test key nothing verifies.
	m, _ := os.ReadFile(filepath.Join(fixtureDir, "release.json"))
	s, _ := os.ReadFile(filepath.Join(fixtureDir, "release.json.sig"))
	if r, _, _ := Verify(m, s, nil, "0.8.0-beta.4", "macos", "universal", "dmg"); r != UnknownKey {
		t.Errorf("no trusted keys: got %s, want unknownKey", r)
	}
}

func TestTestKey(t *testing.T) {
	var k Key
	b, _ := os.ReadFile(filepath.Join(fixtureDir, "test-key.json"))
	if err := json.Unmarshal(b, &k); err != nil {
		t.Fatal(err)
	}
	pub := seedKey(testSeedPhrase).Public().(ed25519.PublicKey)
	if k.PublicKey != base64.StdEncoding.EncodeToString(pub) || k.KeyID != KeyID(pub) {
		t.Errorf("test-key.json isn't the key of the seed phrase in README.md")
	}
	if k.KeyID == releaseKeyID {
		t.Fatal("the fixture key is the release key")
	}
}

func TestTrustListRotation(t *testing.T) {
	// A list of trusted keys: a manifest signed by either verifies.
	f := buildFixtures()
	data := f.files["release.json"]
	test := Key{KeyID(f.test.Public().(ed25519.PublicKey)), base64.StdEncoding.EncodeToString(f.test.Public().(ed25519.PublicKey))}
	other := Key{KeyID(f.other.Public().(ed25519.PublicKey)), base64.StdEncoding.EncodeToString(f.other.Public().(ed25519.PublicKey))}
	sig := pretty(sigFile(other.KeyID, ed25519.Sign(f.other, SignedMessage(data))))
	if r, _, _ := Verify(data, sig, []Key{test, other}, "0.8.0-beta.4", "macos", "universal", "dmg"); r != OK {
		t.Errorf("second trusted key: %s", r)
	}
	// An entry whose keyId doesn't match its public key trusts nothing.
	broken := Key{other.KeyID, test.PublicKey}
	if r, _, _ := Verify(data, sig, []Key{broken}, "0.8.0-beta.4", "macos", "universal", "dmg"); r != UnknownKey {
		t.Errorf("mismatched trust entry: %s", r)
	}
}

func TestIsNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"0.3.1", "0.3.0", true}, {"0.10.0", "0.9.9", true}, {"1.0.0", "0.99", true}, {"0.3.0", "0.3.0-beta.1", true},
		{"0.3.0", "0.3.0", false}, {"0.2.9", "0.3.0", false}, {"0.3.0-beta.2", "0.3.0", false},
		{"1.2.3-beta.10", "1.2.3-beta.2", true}, {"1.2.3-beta.1", "1.2.3-beta", true}, {"1.2.3-beta", "1.2.3-alpha.9", true},
		{"1.2.3-1", "1.2.3-alpha", false}, {"1.2.3-alpha", "1.2.3-1", true}, {"1.2.3-beta.02", "1.2.3-beta.2", false},
		{"0.8.0-beta.5", "0", true}, {"100000000000000000000.0.0", "99999999999999999999.0.0", true},
	} {
		if got := IsNewer(c.a, c.b); got != c.want {
			t.Errorf("IsNewer(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
