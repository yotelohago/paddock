# Validates every protocol fixture against its JSON Schema. Needs jsonschema and referencing: pip install --require-hashes --only-binary :all: -r scripts/requirements-protocol.txt
# Usage: python3 scripts/validate-protocol.py protocol
import base64, binascii, json, sys, pathlib
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
root = pathlib.Path(sys.argv[1])
schemas = {p.name: json.loads(p.read_text()) for p in (root/"schema").glob("*.json")}
reg = Registry().with_resources([(n, Resource.from_contents(s)) for n, s in schemas.items()])
def check(schema_name, doc, label):
    v = Draft202012Validator(schemas[schema_name], registry=reg, format_checker=Draft202012Validator.FORMAT_CHECKER)
    errs = list(v.iter_errors(doc))
    for e in errs: print(f"FAIL {label}: {list(e.absolute_path)} {e.message}")
    return not errs
ok = True
for p in sorted((root/"fixtures/ws").glob("*.json")):
    d = json.loads(p.read_text())
    ok &= check("envelope.schema.json", d, p.name)
    ok &= check(f"{d['type']}.schema.json", d["payload"], p.name)
for p in sorted((root/"fixtures/http").glob("*.json")):
    ok &= check(p.name.split(".")[0] + ".schema.json", json.loads(p.read_text()), p.name)
# Signing test vectors: the signed envelope, and the exact bytes it signs, decoded
# and checked against the schema of its domain ("t").
payload_schemas = {"paddock.batch.v1": "batchPayload.schema.json", "paddock.cancel.v1": "cancelPayload.schema.json",
                   "paddock.keyset.v1": "keySetPayload.schema.json", "paddock.backup.v1": "backupPayload.schema.json"}
signing = sorted((root/"fixtures/signing").glob("*.json"))
if not signing: print("FAIL no signing fixtures"); ok = False
def envelopes(node, path):
    """Every signed envelope ({keyId, payload, signature}) in a vector file, wherever it sits."""
    if isinstance(node, dict):
        if {"keyId", "payload", "signature"} <= node.keys():
            yield path, node
            return
        for k, v in node.items():
            yield from envelopes(v, f"{path}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from envelopes(v, f"{path}[{i}]")

# Vectors that sign something other than an envelope (e.g. the pairing proof, a
# signature over text) have no envelope and are checked by the Go and Swift tests.
no_envelope = {"pair-proof.json"}
for p in signing:
    found = list(envelopes(json.loads(p.read_text()), p.name))
    if not found and p.name not in no_envelope:
        print(f"FAIL {p.name}: no signed envelope found"); ok = False
    for label, env in found:
        ok &= check("signed.schema.json", env, label)
        try:
            payload = json.loads(base64.b64decode(env["payload"], validate=True))
        except (binascii.Error, ValueError) as e:
            print(f"FAIL {label}: the payload isn't base64 JSON: {e}"); ok = False; continue
        schema = payload_schemas.get(payload.get("t")) if isinstance(payload, dict) else None
        if schema is None:
            print(f"FAIL {label}: no schema for the payload domain {payload.get('t') if isinstance(payload, dict) else payload!r}"); ok = False; continue
        ok &= check(schema, payload, f"{label} (decoded payload)")
# App update manifests (update/): the conformance table, its files, and the schemas
# of every manifest and signature a case expects to get past its own check. The
# signatures themselves are verified by the Go test (internal/appupdate) and the apps.
import hashlib, re
upd = root/"fixtures/update"
results = {"ok", "badSignature", "unknownKey", "malformed", "newerFormat", "tagMismatch", "badAssetName",
           "duplicateAsset", "notNewer", "noAsset"}
def valid(schema_name, doc):
    return not list(Draft202012Validator(schemas[schema_name], registry=reg, format_checker=Draft202012Validator.FORMAT_CHECKER).iter_errors(doc))
def load(name):
    try: return json.loads((upd/name).read_bytes())
    except ValueError: return None
try:
    table = json.loads((upd/"cases.json").read_text())
except (OSError, ValueError) as e:
    print(f"FAIL update/cases.json: {e}"); ok = False; table = {"trustedKeys": [], "cases": []}
used = {"README.md", "cases.json"}
for name in table.get("trustedKeys") or []:
    used.add(name); k = load(name) or {}
    try: pub = base64.b64decode(k.get("publicKey", ""), validate=True)
    except binascii.Error: pub = b""
    if set(k) != {"keyId", "publicKey"} or len(pub) != 32 or k["keyId"] != hashlib.sha256(pub).hexdigest()[:16]:
        print(f"FAIL update/{name}: not {{keyId, publicKey}} with keyId = hex of SHA-256(key)[:8]"); ok = False
if not table.get("trustedKeys"): print("FAIL update/cases.json: no trustedKeys"); ok = False
seen, names = set(), set()
for c in table.get("cases") or []:
    label = f"update/cases.json {c.get('name')}"
    if c.get("name") in names: print(f"FAIL {label}: the name appears twice"); ok = False
    names.add(c.get("name"))
    if set(c) - {"asset"} != {"name", "manifest", "signature", "currentVersion", "platform", "arch", "kind", "expect", "note"} or c["expect"] not in results:
        print(f"FAIL {label}: fields or expect"); ok = False; continue
    if (c["expect"] == "ok") != bool(c.get("asset")):
        print(f"FAIL {label}: ok cases, and only they, name the asset"); ok = False
    seen.add(c["expect"])
    for f in (c["manifest"], c["signature"]):
        used.add(f)
        if "/" in f or "\\" in f or not (upd/f).is_file(): print(f"FAIL {label}: no file {f}"); ok = False
    if not ((upd/c["manifest"]).is_file() and (upd/c["signature"]).is_file()): continue
    m, s = load(c["manifest"]), load(c["signature"])
    if c["expect"] not in ("badSignature", "unknownKey") and not valid("update-signature.schema.json", s):
        print(f"FAIL {label}: {c['signature']} doesn't match update-signature.schema.json"); ok = False
    if c["expect"] in ("ok", "notNewer", "noAsset"):
        ok &= check("update-manifest.schema.json", m, f"{label} ({c['manifest']})")
        mine = [a.get("name") for a in m["assets"] if isinstance(a, dict) and (a.get("platform"), a.get("arch"), a.get("kind")) == (c["platform"], c["arch"], c["kind"])]
        if c["expect"] == "ok" and mine != [c["asset"]]:
            print(f"FAIL {label}: {c['asset']} isn't this device's asset in {c['manifest']}"); ok = False
    elif c["expect"] in ("malformed", "newerFormat") and m is not None and valid("update-manifest.schema.json", m):
        print(f"FAIL {label}: the schema accepts {c['manifest']}, which the apps reject as {c['expect']}"); ok = False
if results - seen: print(f"FAIL update/cases.json: no case expects {sorted(results - seen)}"); ok = False
for p in sorted(upd.iterdir()) if upd.is_dir() else []:
    if p.name not in used: print(f"FAIL update/{p.name}: no case uses it"); ok = False
print("all fixtures valid" if ok else "INVALID"); sys.exit(0 if ok else 1)
