"""Raw response diff: the gateway's Vault API against a reference OpenBao or HashiCorp Vault dev server (test tool only).

Sends the same request sequence to both servers and compares, per request:
- the HTTP status code;
- the JSON structure: key sets and value types, recursively;
- the values of fields clients act on (secret data, versions, key lists, flags, mount type).

Volatile values (request ids, timestamps, accessors, UUIDs) are compared by type only. Error message texts are
reported as notes, not differences. Known, accepted differences are read from diff-allowlist.json: each entry names a
request, a JSON path (or "status"), and the reason it is accepted. Anything else fails the run.

Tokens: KG_GATEWAY_TOKEN (gateway token with full KV permissions on mount `secret`) and KG_REFERENCE_TOKEN (the
reference dev server's root token). Secret values are synthetic and are not printed; only paths, types and statuses are.

Output: one JSON object per difference/note per line, then a summary line.
"""

import argparse
import fnmatch
import json
import os
import sys
import uuid

import requests

VALUE_PATHS = {
    "data.data", "data.version", "data.metadata.version", "data.metadata.destroyed", "data.current_version",
    "data.oldest_version", "data.max_versions", "data.keys", "data.cas_required", "data.delete_version_after",
    "data.type", "data.options", "data.options.version", "data.initialized", "data.sealed", "initialized", "sealed",
    "standby", "data.versions", "data.data.a", "data.data.b",
}
VOLATILE_SUFFIXES = ("request_id", "created_time", "updated_time", "deletion_time", "accessor", "uuid", "server_time_utc",
                     "version", "cluster_id", "cluster_name", "id", "creation_time", "issue_time", "expire_time",
                     "last_renewal_time", "creation_ttl", "ttl", "running_plugin_version", "plugin_version")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--gateway", required=True)
    parser.add_argument("--gateway-cacert", default=None)
    parser.add_argument("--reference", required=True, help="reference server URL (OpenBao or HashiCorp Vault dev)")
    parser.add_argument("--reference-name", choices=["openbao", "vault"], default="openbao")
    parser.add_argument("--allowlist", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "diff-allowlist.json"))
    args = parser.parse_args()

    servers = {
        "gateway": (args.gateway.rstrip("/"), os.environ["KG_GATEWAY_TOKEN"], args.gateway_cacert or True),
        "reference": (args.reference.rstrip("/"), os.environ["KG_REFERENCE_TOKEN"], True),
    }
    with open(args.allowlist, encoding="utf-8") as f:
        allow = [a for a in json.load(f)["accepted"] if a.get("reference", args.reference_name) == args.reference_name]

    p = "diff-" + uuid.uuid4().hex[:8]
    seq = [
        ("health", "GET", "sys/health", None, None, True),
        ("seal_status", "GET", "sys/seal-status", None, None, False),
        ("leader", "GET", "sys/leader", None, None, False),
        ("lookup_self", "GET", "auth/token/lookup-self", None, None, True),
        ("no_token", "GET", f"secret/data/{p}/x", None, None, False),
        ("bad_token", "GET", f"secret/data/{p}/x", None, None, "hvs.invalid-token-for-diff"),
        ("mount_info", "GET", "sys/mounts/secret", None, None, True),
        ("ui_mount", "GET", f"sys/internal/ui/mounts/secret/{p}/app", None, None, True),
        ("unknown_mount_info", "GET", "sys/mounts/nosuch", None, None, True),
        ("list_empty", "LIST", f"secret/metadata/{p}", None, None, True),
        ("read_missing", "GET", f"secret/data/{p}/app", None, None, True),
        ("create", "POST", f"secret/data/{p}/app", {"data": {"a": "1"}, "options": {"cas": 0}}, None, True),
        ("cas_conflict", "POST", f"secret/data/{p}/app", {"data": {"a": "x"}, "options": {"cas": 0}}, None, True),
        ("update", "PUT", f"secret/data/{p}/app", {"data": {"a": "2", "b": "keep"}, "options": {"cas": 1}}, None, True),
        ("read", "GET", f"secret/data/{p}/app", None, None, True),
        ("read_v1", "GET", f"secret/data/{p}/app?version=1", None, None, True),
        ("read_v9", "GET", f"secret/data/{p}/app?version=9", None, None, True),
        ("patch_wrong_type", "PATCH", f"secret/data/{p}/app", {"data": {"a": "3"}}, "application/json", True),
        ("patch", "PATCH", f"secret/data/{p}/app", {"data": {"a": "3", "b": None}}, "application/merge-patch+json", True),
        ("list", "LIST", f"secret/metadata/{p}", None, None, True),
        ("list_get", "GET", f"secret/metadata/{p}?list=true", None, None, True),
        ("metadata", "GET", f"secret/metadata/{p}/app", None, None, True),
        ("soft_delete", "DELETE", f"secret/data/{p}/app", None, None, True),
        ("read_deleted", "GET", f"secret/data/{p}/app", None, None, True),
        ("undelete", "POST", f"secret/undelete/{p}/app", {"versions": [3]}, None, True),
        ("delete_v1", "POST", f"secret/delete/{p}/app", {"versions": [1]}, None, True),
        ("destroy_v2", "POST", f"secret/destroy/{p}/app", {"versions": [2]}, None, True),
        ("read_destroyed", "GET", f"secret/data/{p}/app?version=2", None, None, True),
        ("metadata_after", "GET", f"secret/metadata/{p}/app", None, None, True),
        ("config", "GET", "secret/config", None, None, True),
        ("malformed_json", "POST", f"secret/data/{p}/bad", "{not json", None, True),
        ("missing_data", "POST", f"secret/data/{p}/bad", {"nodata": 1}, None, True),
        ("delete_metadata", "DELETE", f"secret/metadata/{p}/app", None, None, True),
        ("metadata_gone", "GET", f"secret/metadata/{p}/app", None, None, True),
    ]

    out, failures, notes = [], 0, 0
    for name, method, path, body, ctype, tok in seq:
        res = {}
        for server, (base, token, verify) in servers.items():
            headers = {}
            if tok is True:
                headers["X-Vault-Token"] = token
            elif isinstance(tok, str):
                headers["X-Vault-Token"] = tok
            data = None
            if body is not None:
                data = body if isinstance(body, str) else json.dumps(body)
                headers["Content-Type"] = ctype or "application/json"
            r = requests.request(method, base + "/v1/" + path, headers=headers, data=data, verify=verify, timeout=30)
            try:
                j = r.json() if r.content else None
            except ValueError:
                j = "<non-json>"
            res[server] = (r.status_code, j)

        (gs, gj), (os_, oj) = res["gateway"], res["reference"]
        diffs = []
        if gs != os_:
            diffs.append(("status", f"gateway {gs}, {args.reference_name} {os_}"))
        compare("", gj, oj, diffs)
        for path_, detail in diffs:
            kind = "note" if path_.startswith("errors") else "diff"
            reason = next((a["reason"] for a in allow
                           if fnmatch.fnmatchcase(name, a["request"]) and fnmatch.fnmatchcase(path_, a["path"])), None)
            if kind == "diff" and reason is None:
                failures += 1
            elif kind == "note":
                notes += 1
            out.append({"request": name, "path": path_, "kind": kind, "detail": detail,
                        **({"accepted": reason} if reason and kind == "diff" else {})})

    for o in out:
        print(json.dumps(o))
    print(json.dumps({"summary": True, "reference": args.reference_name, "requests": len(seq), "unexpected": failures,
                      "accepted": sum(1 for o in out if "accepted" in o), "notes": notes, "passed": failures == 0}))
    return 0 if failures == 0 else 1


def tname(v):
    return "null" if v is None else type(v).__name__


def compare(path, g, o, diffs):
    if isinstance(g, dict) and isinstance(o, dict):
        for k in sorted(set(g) | set(o)):
            sub = f"{path}.{k}" if path else k
            if k not in g:
                diffs.append((sub, "missing in gateway (reference: " + tname(o[k]) + ")"))
            elif k not in o:
                diffs.append((sub, "extra in gateway (" + tname(g[k]) + ")"))
            else:
                compare(sub, g[k], o[k], diffs)
        return
    if path.startswith("errors"):
        if g != o:
            diffs.append((path, "error text differs: gateway " + json.dumps(g)[:160] + " / reference " + json.dumps(o)[:160]))
        return
    if tname(g) != tname(o):
        diffs.append((path, f"type: gateway {tname(g)}, reference {tname(o)}"))
        return
    if path in VALUE_PATHS or (path.startswith("data.versions.") and path.endswith(".destroyed")):
        if g != o:
            diffs.append((path, "value differs"))


if __name__ == "__main__":
    sys.exit(main())
