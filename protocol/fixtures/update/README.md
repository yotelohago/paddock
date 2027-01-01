# App update fixtures

Every release carries two extra files that the apps update themselves from:

- `paddock-update.json`, the manifest: the release's version, tag and installers
  (name, platform, arch, kind, size, SHA-256), schema `update-manifest.schema.json`;
- `paddock-update.json.sig`, its detached Ed25519 signature, schema
  `update-signature.schema.json`.

This folder is the conformance test for the code that checks them. `cases.json`
is a table of `{name, manifest, signature, currentVersion, platform, arch, kind,
expect, asset?, note}`: verify `manifest` with `signature`, trusting exactly the
keys listed in `trustedKeys` (only `test-key.json`), as an app at
`currentVersion` on that platform, arch and kind. The result must be `expect`,
and for `ok` the picked asset must be named `asset`. Every implementation (the Go
reference in `go/internal/appupdate`, and each app's own) runs every case.

`expect` is one of `ok`, `badSignature`, `unknownKey`, `malformed`,
`newerFormat`, `tagMismatch`, `badAssetName`, `duplicateAsset`, `notNewer`,
`noAsset`.

## The checks, in order

The first failure is the result.

1. **Signature.** The signature file is a JSON object with `format` 1 and
   `algorithm` exactly `"ed25519"`, else `badSignature`. Its `keyId` must equal,
   exactly, the keyId of a trusted key, else `unknownKey` (there is no fallback to
   another key). `signature` must be standard padded base64 of exactly 64 bytes,
   and verify under that key over the ASCII bytes `paddock-update-manifest-v1\n`
   followed by the manifest's exact bytes (never a re-serialization), else
   `badSignature`. A keyId is the lower-case hex of the first 8 bytes of SHA-256
   of the raw 32-byte public key.
2. **JSON.** The manifest is a JSON object, else `malformed`.
3. **Format**, read before anything else (a newer format may change every other
   field): an integer above 1 is `newerFormat`; anything but the number 1 is
   `malformed`.
4. **Product and version.** `product` is `"paddock"` and `version` a string
   matching `^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$` (ASCII digits, no build
   metadata), else `malformed`.
5. **Tag.** `tag` is exactly `"v" + version`, else `tagMismatch`.
6. **Assets.** `assets` is a list of JSON objects, else `malformed`. An entry
   whose `platform`, `arch` and `kind` aren't strings forming one of the seven
   known combinations below is **ignored entirely**: not validated, never a
   duplicate, never picked. That is what lets a later release add an installer
   (say windows/arm64/msi) without older apps rejecting its manifest. Values
   are exact and case-sensitive (`MacOS` isn't `macos`). The known entries then
   go through three passes over the whole list:
   1. sizes and hashes: an integer `size` from 1 to 2147483648 (2 GiB) written
      without a fraction, and `sha256` of 64 lower-case hex digits, else
      `malformed`;
   2. names: `name` is a string and exactly the one expected for its platform,
      arch and kind, else `badAssetName`. For version V: `Paddock-V.dmg`
      (macos/universal/dmg), `Paddock-V-windows-x64.msi` (windows/x64/msi),
      `Paddock-V-linux-<x64|arm64>.<deb|rpm>` (linux/x64 or arm64/deb or rpm),
      and `Paddock-V-android-universal.apk` (android/universal/apk). So a name
      is never a path;
   3. no two known entries share a platform, arch and kind, else
      `duplicateAsset`.
7. **Newer.** `version` sorts after `currentVersion`, else `notNewer` (this is
   what stops an old, genuinely signed manifest from being replayed). X.Y.Z
   compare as numbers; a pre-release sorts before its release; two pre-releases
   compare identifier by identifier (split on `.`): numeric ones as numbers and
   before alphanumeric ones, which compare in ASCII order, and with the rest
   equal the shorter list sorts first (`1.2.3-beta.2` < `1.2.3-beta.10` <
   `1.2.3-rc.1` < `1.2.3`). The running version is read leniently: a missing or
   non-numeric X, Y or Z counts as 0.
8. **This device's asset**: the known entry with its platform, arch and kind,
   else `noAsset`.

Unknown fields are ignored, in the manifest and in its assets; `released` is
informational and isn't checked. An asset never carries a URL the app uses:
apps build it as
`https://github.com/yotelohago/paddock/releases/download/<tag>/<name>`.

Not in the table, because it happens around the check rather than in it: the
download (redirects only to GitHub's hosts, the size caps of 64 KiB for the
manifest and 1 KiB for the signature, stopping once more than `size` bytes
arrive, and the exact size and SHA-256 of the installer).

## The keys

Only fixture keys sign anything here; no release build trusts them. Each is an
Ed25519 private key whose 32-byte seed is SHA-256 of a public phrase (UTF-8):

- the TEST key (`test-key.json`, the one every case trusts):
  `paddock update manifest TEST key, never trusted by release builds` <!-- secret-scan:allow: test vector -->
- the OTHER key (signs the `unknownKey` and wrong-key cases, trusted by no case):
  `paddock update manifest OTHER key, never trusted by anything` <!-- secret-scan:allow: test vector -->

The release key's private half never leaves the maintainer's keychain. Its
public key is the only one release builds trust.

## Regenerating

From `go/`:

```bash
PADDOCK_WRITE_FIXTURES=1 go test ./internal/appupdate -run '^TestFixturesUpToDate$'
go test ./internal/appupdate && python3 ../scripts/validate-protocol.py ../protocol
```

Ed25519 signatures are deterministic, so regenerating without changing
`buildFixtures` (in `go/internal/appupdate/fixtures_test.go`) writes the same
bytes; `TestFixturesUpToDate` fails whenever the files here differ from what it
makes. Every file but this README is generated: change the generator, not the
files. `.gitattributes` keeps them byte-exact (no line-ending conversion),
because a signature covers the exact bytes.
