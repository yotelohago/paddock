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
                   "paddock.keyset.v1": "keySetPayload.schema.json"}
signing = sorted((root/"fixtures/signing").glob("*.json"))
if not signing: print("FAIL no signing fixtures"); ok = False
for p in signing:
    d = json.loads(p.read_text())
    ok &= check("signed.schema.json", d["signed"], p.name)
    try:
        payload = json.loads(base64.b64decode(d["signed"]["payload"], validate=True))
    except (binascii.Error, ValueError) as e:
        print(f"FAIL {p.name}: the payload isn't base64 JSON: {e}"); ok = False; continue
    schema = payload_schemas.get(payload.get("t")) if isinstance(payload, dict) else None
    if schema is None:
        print(f"FAIL {p.name}: no schema for the payload domain {payload.get('t') if isinstance(payload, dict) else payload!r}"); ok = False; continue
    ok &= check(schema, payload, f"{p.name} (decoded payload)")
print("all fixtures valid" if ok else "INVALID"); sys.exit(0 if ok else 1)
