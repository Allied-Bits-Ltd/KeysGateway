"""Vault KV v2 interoperability check with the hvac client (a test tool, never a gateway dependency).

Runs the same scenario against the gateway or a reference OpenBao server. Tokens come from environment variables
(KG_VAULT_TOKEN, KG_VAULT_SCOPED_TOKEN), never from the command line, and nothing secret is printed: each step
reports only its name, whether it passed, and a short non-secret detail.

Output: one JSON object per line per step, then a summary line {"summary": true, "passed": ..., "steps": N}.
"""

import argparse
import json
import os
import sys
import traceback

import hvac
from hvac import exceptions


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--addr", required=True)
    parser.add_argument("--cacert", default=None)
    parser.add_argument("--target", choices=["gateway", "openbao", "vault"], required=True)
    parser.add_argument("--prefix", default="hvac")
    args = parser.parse_args()

    token = os.environ["KG_VAULT_TOKEN"]
    scoped_token = os.environ["KG_VAULT_SCOPED_TOKEN"]
    verify = args.cacert if args.cacert else True
    client = hvac.Client(url=args.addr, token=token, verify=verify)
    scoped = hvac.Client(url=args.addr, token=scoped_token, verify=verify)
    kv = client.secrets.kv.v2
    mount = "secret"
    path = args.prefix + "/app"

    results = []

    def step(name, gateway_only=False):
        def wrap(fn):
            if gateway_only and args.target != "gateway":
                results.append({"step": name, "skipped": True, "detail": "gateway-only step"})
                return fn
            try:
                detail = fn()
                results.append({"step": name, "passed": True, "detail": detail or ""})
            except Exception as ex:  # noqa: BLE001 - every failure is reported as the step's result
                results.append({"step": name, "passed": False, "detail": type(ex).__name__ + ": " + _safe(ex)})
                if os.environ.get("KG_VAULT_TRACE"):
                    traceback.print_exc(file=sys.stderr)
            return fn
        return wrap

    def expect(condition, message):
        if not condition:
            raise AssertionError(message)

    def expect_raises(exc_type, fn, message):
        try:
            fn()
        except exc_type:
            return
        raise AssertionError(message)

    @step("health")
    def _():
        h = client.sys.read_health_status(method="GET")
        h = h.json() if hasattr(h, "json") else h
        expect(h["initialized"] is True and h["sealed"] is False, "not initialized/unsealed")
        return "initialized, unsealed"

    @step("seal_status")
    def _():
        s = client.sys.read_seal_status()
        expect(s["initialized"] is True and s["sealed"] is False, "not initialized/unsealed")
        expect(client.sys.is_sealed() is False, "is_sealed")
        return "unsealed"

    @step("lookup_self")
    def _():
        expect(client.is_authenticated(), "token not authenticated")
        data = client.auth.token.lookup_self()["data"]
        expect("policies" in data, "no policies in lookup-self")
        return "authenticated"

    @step("mount_info")
    def _():
        info = client.adapter.get("/v1/sys/mounts/" + mount)
        data = info["data"] if "data" in info else info
        expect(data["type"] == "kv", "mount type " + str(data["type"]))
        expect(str(data["options"]["version"]) == "2", "kv version")
        return "kv v2"

    @step("create_cas0")
    def _():
        r = kv.create_or_update_secret(path=path, secret={"a": "1"}, cas=0, mount_point=mount)
        expect(r["data"]["version"] == 1, "version " + str(r["data"]["version"]))
        return "version 1"

    @step("read")
    def _():
        r = kv.read_secret_version(path=path, mount_point=mount, raise_on_deleted_version=True)
        expect(r["data"]["data"] == {"a": "1"}, "value differs")
        expect(r["data"]["metadata"]["version"] == 1, "version")
        return "value matches"

    @step("cas_conflict_refused")
    def _():
        expect_raises(exceptions.InvalidRequest,
                      lambda: kv.create_or_update_secret(path=path, secret={"a": "x"}, cas=0, mount_point=mount),
                      "cas=0 on an existing secret was accepted")
        return "400"

    @step("update_cas1")
    def _():
        r = kv.create_or_update_secret(path=path, secret={"a": "2", "b": "keep"}, cas=1, mount_point=mount)
        expect(r["data"]["version"] == 2, "version")
        return "version 2"

    @step("read_version_1")
    def _():
        r = kv.read_secret_version(path=path, version=1, mount_point=mount, raise_on_deleted_version=True)
        expect(r["data"]["data"] == {"a": "1"}, "old version differs")
        return "version 1 intact"

    @step("patch")
    def _():
        kv.patch(path=path, secret={"a": "3"}, mount_point=mount)
        r = kv.read_secret_version(path=path, mount_point=mount, raise_on_deleted_version=True)
        expect(r["data"]["data"] == {"a": "3", "b": "keep"}, "patched value differs")
        expect(r["data"]["metadata"]["version"] == 3, "version")
        return "version 3, merged"

    @step("list")
    def _():
        r = kv.list_secrets(path=args.prefix, mount_point=mount)
        expect("app" in r["data"]["keys"], "key not listed")
        return "listed"

    @step("metadata")
    def _():
        m = kv.read_secret_metadata(path=path, mount_point=mount)["data"]
        expect(m["current_version"] == 3, "current_version")
        expect(sorted(m["versions"].keys()) == ["1", "2", "3"], "versions")
        return "3 versions"

    @step("soft_delete_latest")
    def _():
        kv.delete_latest_version_of_secret(path=path, mount_point=mount)
        expect_raises(exceptions.InvalidPath,
                      lambda: kv.read_secret_version(path=path, mount_point=mount, raise_on_deleted_version=True),
                      "deleted version still readable")
        r = kv.read_secret_version(path=path, mount_point=mount, raise_on_deleted_version=False)
        expect(r["data"]["data"] is None and r["data"]["metadata"]["deletion_time"], "deleted body")
        return "404 with deletion_time"

    @step("undelete")
    def _():
        kv.undelete_secret_versions(path=path, versions=[3], mount_point=mount)
        r = kv.read_secret_version(path=path, mount_point=mount, raise_on_deleted_version=True)
        expect(r["data"]["data"]["a"] == "3", "value after undelete")
        return "restored"

    @step("delete_versions")
    def _():
        kv.delete_secret_versions(path=path, versions=[1], mount_point=mount)
        expect_raises(exceptions.InvalidPath,
                      lambda: kv.read_secret_version(path=path, version=1, mount_point=mount, raise_on_deleted_version=True),
                      "version 1 still readable")
        return "version 1 deleted"

    @step("destroy_versions")
    def _():
        kv.destroy_secret_versions(path=path, versions=[2], mount_point=mount)
        m = kv.read_secret_metadata(path=path, mount_point=mount)["data"]
        expect(m["versions"]["2"]["destroyed"] is True, "version 2 not destroyed")
        return "version 2 destroyed"

    @step("config")
    def _():
        c = kv.read_configuration(mount_point=mount)["data"]
        expect(c["cas_required"] is False, "cas_required")
        return "cas_required false"

    @step("delete_metadata")
    def _():
        kv.delete_metadata_and_all_versions(path=path, mount_point=mount)
        expect_raises(exceptions.InvalidPath,
                      lambda: kv.read_secret_metadata(path=path, mount_point=mount),
                      "metadata still readable")
        return "gone"

    @step("scoped_token_denied")
    def _():
        expect_raises(exceptions.Forbidden,
                      lambda: scoped.secrets.kv.v2.read_secret_version(path=path, mount_point=mount, raise_on_deleted_version=True),
                      "scoped token read another mount")
        return "403"

    @step("bad_token_denied")
    def _():
        bad = hvac.Client(url=args.addr, token="hvs.invalid-token-for-interop", verify=verify)
        expect(not bad.is_authenticated(), "bad token authenticated")
        return "403"

    @step("write_once_mount", gateway_only=True)
    def _():
        once = args.prefix + "-principal"
        kv.create_or_update_secret(path=once, secret={"key": "QUJD"}, mount_point="tde")
        expect_raises(exceptions.InvalidRequest,
                      lambda: kv.create_or_update_secret(path=once, secret={"key": "REVG"}, mount_point="tde"),
                      "write-once secret was overwritten")
        r = kv.read_secret_version(path=once, mount_point="tde", raise_on_deleted_version=True)
        expect(r["data"]["data"] == {"key": "QUJD"}, "write-once value changed")
        return "second write refused"

    for r in results:
        print(json.dumps(r))
    executed = [r for r in results if not r.get("skipped")]
    passed = all(r["passed"] for r in executed)
    print(json.dumps({"summary": True, "client": "hvac " + hvac.__version__ if hasattr(hvac, "__version__") else "hvac",
                      "target": args.target, "passed": passed, "steps": len(executed),
                      "skipped": len(results) - len(executed)}))
    return 0 if passed else 1


def _safe(ex):
    """Exception text without request bodies or tokens: hvac errors carry the server's error strings only."""
    text = str(ex).replace("\n", " ")
    return text[:300]


if __name__ == "__main__":
    sys.exit(main())
