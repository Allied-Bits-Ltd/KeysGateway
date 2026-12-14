"""Transit reference comparison: one request suite against HashiCorp Vault, OpenBao and the gateway (test tool only).

Commands:
  run      Sends every case of suite.json to one target and writes, per case, the HTTP status, the error and warning
           texts and the shape of the response (field names and JSON types, recursively). Values are never recorded.
  diff     Compares two or more results written by `run` and prints, per case, where the targets differ.
  vectors  Creates an exportable test-only key on a reference server, encrypts fixed plaintexts with it and exports the
           key: one entry of tests/KeysGateway.Core.Tests/Fixtures/transit-vectors.json.
  reverse  Imports the key of each fixture entry into a reference server (the CLI's `transit import`) and decrypts the
           gateway ciphertexts made with it (written by TransitVectorTests when KEYSGATEWAY_TRANSIT_VECTOR_OUT is set;
           that file names each key by its `source` only: the key itself is read from the fixture).

Tokens come from the environment, never the command line: KG_TRANSIT_TOKEN (may create, configure, rotate and delete
keys on the mount `transit`) and KG_TRANSIT_NOCREATE_TOKEN (may encrypt and decrypt but not create keys).
"""

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = os.path.join(HERE, "..", "..", "..", "tests", "KeysGateway.Core.Tests", "Fixtures", "transit-vectors.json")
PLACEHOLDER = re.compile(r"\{\$([a-z0-9_]+)(?:\|([a-z]+)(?:=([^}]*))?)?\}")


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    run.add_argument("--addr", required=True)
    run.add_argument("--cacert", default=None)
    run.add_argument("--name", required=True, help="target name recorded in the result (vault, openbao, gateway)")
    run.add_argument("--suite", default=os.path.join(HERE, "suite.json"))
    run.add_argument("--out", required=True)
    diff = sub.add_parser("diff")
    diff.add_argument("results", nargs="+")
    diff.add_argument("--ignore", action="append", default=[], help="a field to leave out of the shape comparison, e.g. mount_type")
    diff.add_argument("--table", action="store_true", help="print a Markdown table of statuses and error texts")
    vec = sub.add_parser("vectors")
    vec.add_argument("--addr", required=True)
    vec.add_argument("--name", required=True)
    vec.add_argument("--out", required=True)
    rev = sub.add_parser("reverse")
    rev.add_argument("--addr", required=True)
    rev.add_argument("--cli", required=True, help="vault.exe or bao.exe, for `transit import`")
    rev.add_argument("--gateway-ciphertexts", required=True)
    rev.add_argument("--fixture", default=FIXTURE, help="the vectors file the keys are read from (default: the repository's fixture)")
    args = parser.parse_args()
    return {"run": cmd_run, "diff": cmd_diff, "vectors": cmd_vectors, "reverse": cmd_reverse}[args.command](args)


# ---------------------------------------------------------------------------------------------------------------- run

def cmd_run(args):
    with open(args.suite, encoding="utf-8") as f:
        suite = json.load(f)
    tokens = {"full": os.environ["KG_TRANSIT_TOKEN"], "nocreate": os.environ["KG_TRANSIT_NOCREATE_TOKEN"]}
    verify = args.cacert or True
    prefix = "t" + uuid.uuid4().hex[:6] + "-"
    saved = {}
    results = []
    for case in suite["cases"]:
        path = case["path"].replace("{p}", prefix)
        headers = {}
        if case.get("token", "full") != "none":
            headers["X-Vault-Token"] = tokens[case.get("token", "full")]
        data = None
        try:
            if "raw_body" in case:
                data = case["raw_body"]
            elif "body" in case:
                data = json.dumps(substitute(case["body"], saved))
        except ValueError as e:
            # A saved value this case needs is missing or unusable (an earlier case failed): record it, go on.
            print(f"{case['name']}: {e}", file=sys.stderr)
            results.append({"case": case["name"], "status": "SubstitutionError", "errors": [str(e)]})
            continue
        if data is not None and case.get("content_type", "application/json"):
            headers["Content-Type"] = case.get("content_type", "application/json")
        try:
            r = requests.request(case["method"], args.addr.rstrip("/") + "/v1/" + path, headers=headers, data=data,
                                 verify=verify, timeout=60)
        except requests.exceptions.RequestException as e:
            print(f"{case['name']}: {type(e).__name__}", file=sys.stderr)
            results.append({"case": case["name"], "status": type(e).__name__})
            continue
        try:
            body = r.json() if r.content else None
        except ValueError:
            body = "<non-json>"
        for var, where in case.get("save", {}).items():
            saved[var] = pick(body, where)
        result = {"case": case["name"], "status": r.status_code}
        if isinstance(body, dict):
            # The per-run key name prefix is written as {p}, so that texts naming a key compare equal.
            result["errors"] = [e.replace(prefix, "{p}") for e in body["errors"]] if body.get("errors") is not None else None
            if body.get("warnings"):
                result["warnings"] = [w.replace(prefix, "{p}") for w in body["warnings"]]
            shown = pick(body, case["focus"]) if "focus" in case else {k: v for k, v in body.items() if k not in ("errors", "warnings")}
            result["shape"] = shape(shown)
        elif body is not None:
            result["shape"] = "<non-json>"
        results.append(result)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"target": args.name, "cases": results}, f, indent=1)
    print(f"{args.name}: {len(results)} cases written to {args.out}")
    return 0


def substitute(value, saved):
    """Replaces {$var} and {$var|transform=arg} in strings with saved (or transformed) values."""
    if isinstance(value, dict):
        return {k: substitute(v, saved) for k, v in value.items()}
    if isinstance(value, list):
        return [substitute(v, saved) for v in value]
    if not isinstance(value, str):
        return value
    m = PLACEHOLDER.fullmatch(value)
    if not m:
        return value
    text = saved.get(m.group(1)) or ""
    return transform(text, m.group(2), m.group(3))


def transform(ct, name, arg):
    """Ciphertext manipulations for the error cases."""
    if name is None:
        return ct
    if not ct:
        raise ValueError(f"no saved ciphertext for the '{name}' transform")
    head, _, payload = ct.rpartition(":")
    if name == "version":   # vault:v<arg>:<payload>
        return f"vault:v{arg}:{payload}"
    if name == "tamper":    # flip the last byte (the end of the tag)
        raw = bytearray(base64.b64decode(payload))
        if not raw:
            raise ValueError("the saved ciphertext has no payload to tamper with")
        raw[-1] ^= 1
        return f"{head}:{base64.b64encode(bytes(raw)).decode()}"
    if name == "space":     # a space in the middle of the Base64
        return f"{head}:{payload[:8]} {payload[8:]}"
    if name == "crlf":      # a line break in the middle of the Base64
        return f"{head}:{payload[:8]}\r\n{payload[8:]}"
    if name == "lf":
        return f"{head}:{payload[:8]}\n{payload[8:]}"
    if name == "nopad":     # the Base64 without its padding
        return f"{head}:{payload.rstrip('=')}"
    raise ValueError(name)


def pick(body, where):
    node = body
    for part in where.split("."):
        if isinstance(node, dict):
            node = node.get(part)
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return None
    return node


def shape(v):
    """Field names and JSON types, recursively; never values."""
    if isinstance(v, dict):
        return {k: shape(x) for k, x in sorted(v.items())}
    if isinstance(v, list):
        if v and all(isinstance(x, dict) for x in v):
            return [shape(x) for x in v]
        kinds = sorted({jtype(x) for x in v})
        return "array<" + "|".join(kinds) + ">" if kinds else "array<>"
    return jtype(v)


def jtype(v):
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, int):
        return "int"
    if isinstance(v, float):
        return "float"
    if isinstance(v, str):
        return "string"
    return "object" if isinstance(v, dict) else "array"


# --------------------------------------------------------------------------------------------------------------- diff

def cmd_diff(args):
    targets = []
    for path in args.results:
        with open(path, encoding="utf-8") as f:
            r = json.load(f)
        for c in r["cases"]:
            for field in args.ignore:
                drop(c.get("shape"), field.split("."))
        targets.append((r["target"], {c["case"]: c for c in r["cases"]}))
    if args.table:
        return print_table(targets)
    names = [t[0] for t in targets]
    cases = list(targets[0][1])
    differing = 0
    for case in cases:
        rows = [t[1].get(case, {}) for t in targets]
        if all(same(rows[0], r) for r in rows[1:]):
            continue
        differing += 1
        print(f"## {case}")
        for name, r in zip(names, rows):
            print(f"  {name:8} {r.get('status')} errors={json.dumps(r.get('errors'))}"
                  + (f" warnings={json.dumps(r.get('warnings'))}" if r.get("warnings") else ""))
        base = rows[0].get("shape")
        for name, r in zip(names[1:], rows[1:]):
            for d in shape_diff("", base, r.get("shape")):
                print(f"  shape {names[0]} vs {name}: {d}")
    print(f"{differing} of {len(cases)} cases differ")
    return 0


def drop(node, parts):
    """Removes an ignored field (a dotted path into the shape) before comparing."""
    if not isinstance(node, dict):
        return
    if len(parts) == 1:
        node.pop(parts[0], None)
    else:
        drop(node.get(parts[0]), parts[1:])


def print_table(targets):
    """A Markdown table: per case, each target's status and error texts (shape differences are marked with *)."""
    names = [t[0] for t in targets]
    print("| Case | " + " | ".join(names) + " |")
    print("|---|" + "---|" * len(names))
    for case in targets[0][1]:
        rows = [t[1].get(case, {}) for t in targets]
        cells = []
        for r in rows:
            text = "; ".join(e.replace("\n", " ").replace("\t", "").strip() for e in (r.get("errors") or []))
            star = "*" if r.get("shape") != rows[0].get("shape") else ""
            cells.append(f"{r.get('status')}{star}" + (f" `{text}`" if text else ""))
        print(f"| {case} | " + " | ".join(cells) + " |")
    return 0


def same(a, b):
    return a.get("status") == b.get("status") and a.get("errors") == b.get("errors") and a.get("shape") == b.get("shape") \
        and a.get("warnings") == b.get("warnings")


def shape_diff(path, a, b):
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            sub = f"{path}.{k}" if path else k
            if k not in b:
                yield f"{sub} only in the first ({a[k] if not isinstance(a[k], (dict, list)) else 'object'})"
            elif k not in a:
                yield f"{sub} only in the second ({b[k] if not isinstance(b[k], (dict, list)) else 'object'})"
            else:
                yield from shape_diff(sub, a[k], b[k])
    elif isinstance(a, list) and isinstance(b, list):
        for i in range(max(len(a), len(b))):
            yield from shape_diff(f"{path}[{i}]", a[i] if i < len(a) else None, b[i] if i < len(b) else None)
    elif a != b:
        yield f"{path}: {a} vs {b}"


# ------------------------------------------------------------------------------------------------------------ vectors

PLAINTEXT_LENGTHS = [0, 1, 16, 32, 1000]


def plaintext(length):
    return bytes((i * 7 + 3) % 256 for i in range(length))


def cmd_vectors(args):
    """Test-only key: created exportable, used for five encryptions, exported once."""
    s = session()
    base = args.addr.rstrip("/") + "/v1/transit/"
    key = "test-only-vector-key-" + uuid.uuid4().hex[:6]
    check(s.post(base + "keys/" + key, json={"type": "aes256-gcm96", "exportable": True}))
    entries = []
    for n in PLAINTEXT_LENGTHS:
        pt = base64.b64encode(plaintext(n)).decode()
        r = check(s.post(base + "encrypt/" + key, json={"plaintext": pt}))
        entries.append({"plaintext": pt, "ciphertext": r.json()["data"]["ciphertext"]})
    exported = check(s.get(base + "export/encryption-key/" + key + "/1")).json()["data"]["keys"]["1"]
    out = {"source": args.name, "note": "test-only key, never use", "type": "aes256-gcm96", "version": 1,
           "key": exported, "vectors": entries}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(f"{args.name}: {len(entries)} vectors written to {args.out}")
    return 0


def cmd_reverse(args):
    """Imports each fixture key into the reference server and decrypts the gateway's ciphertexts made with it."""
    with open(args.gateway_ciphertexts, encoding="utf-8") as f:
        sets = json.load(f)["sets"]
    with open(args.fixture, encoding="utf-8") as f:
        keys = {e["source"]: e["key"] for e in json.load(f)["sets"]}
    s = session()
    base = args.addr.rstrip("/") + "/v1/transit/"
    env = dict(os.environ, VAULT_ADDR=args.addr, BAO_ADDR=args.addr, VAULT_TOKEN=os.environ["KG_TRANSIT_TOKEN"],
               BAO_TOKEN=os.environ["KG_TRANSIT_TOKEN"])
    failures = 0
    for entry in sets:
        key = "test-only-import-" + uuid.uuid4().hex[:6]
        if entry["source"] not in keys:
            print(f"{entry['source']}: no key of this source in the fixture")
            failures += 1
            continue
        with tempfile.TemporaryDirectory() as tmp:
            key_file = os.path.join(tmp, "key")
            with open(key_file, "w", encoding="ascii") as f:
                f.write(keys[entry["source"]])
            p = subprocess.run([args.cli, "transit", "import", "transit/keys/" + key, "@" + key_file, "type=aes256-gcm96"],
                               env=env, capture_output=True, text=True, timeout=600)
        if p.returncode != 0:
            print(f"{entry['source']}: import failed (exit {p.returncode})")
            failures += 1
            continue
        for i, v in enumerate(entry["vectors"]):
            r = s.post(base + "decrypt/" + key, json={"ciphertext": v["ciphertext"]})
            ok = r.status_code == 200 and r.json()["data"]["plaintext"] == v["plaintext"]
            failures += 0 if ok else 1
            print(f"{entry['source']} key, gateway ciphertext {i} ({len(base64.b64decode(v['plaintext']))} bytes): "
                  f"{'decrypted, plaintext matches' if ok else 'FAILED, status ' + str(r.status_code)}")
    print("reverse: " + ("all passed" if failures == 0 else f"{failures} failed"))
    return 0 if failures == 0 else 1


def session():
    s = requests.Session()
    s.headers["X-Vault-Token"] = os.environ["KG_TRANSIT_TOKEN"]
    return s


def check(r):
    if r.status_code >= 400:
        raise SystemExit(f"{r.request.method} {r.url.split('/v1/')[1]}: HTTP {r.status_code} {r.text[:200]}")
    return r


if __name__ == "__main__":
    sys.exit(main())
