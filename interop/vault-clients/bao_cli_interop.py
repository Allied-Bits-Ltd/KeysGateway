"""Vault KV v2 interoperability check with the OpenBao `bao` CLI (a test tool, never a gateway dependency).

The same scenario as hvac_interop.py, driven through `bao kv ...`, `bao read`, `bao token lookup`. Tokens come from
KG_VAULT_TOKEN / KG_VAULT_SCOPED_TOKEN and are handed to the CLI through BAO_TOKEN in its environment, never on its
command line. The CLI's stdout is parsed, never printed; stderr is reduced to its first error line.

Output: one JSON object per line per step, then a summary line.
"""

import argparse
import json
import os
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--addr", required=True)
    parser.add_argument("--cacert", default=None)
    parser.add_argument("--target", choices=["gateway", "openbao", "vault"], required=True)
    parser.add_argument("--prefix", default="cli")
    parser.add_argument("--bao", default=os.environ.get("KEYSGATEWAY_BAO") or os.path.join(
        os.environ.get("LOCALAPPDATA", ""), "Programs", "openbao", "bao.exe"))
    args = parser.parse_args()

    token = os.environ["KG_VAULT_TOKEN"]
    scoped_token = os.environ["KG_VAULT_SCOPED_TOKEN"]
    path = args.prefix + "/app"
    results = []

    def bao(*argv, tok=None, expect_ok=True):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("BAO_", "VAULT_"))}
        # The bao and vault CLIs read BAO_* and VAULT_* respectively; set both.
        for pfx in ("BAO_", "VAULT_"):
            env[pfx + "ADDR"] = args.addr
            env[pfx + "TOKEN"] = tok if tok is not None else token
            if args.cacert:
                env[pfx + "CACERT"] = args.cacert
        p = subprocess.run([args.bao, *argv], env=env, capture_output=True, text=True, timeout=60)
        if expect_ok and p.returncode != 0:
            raise CliError(p.returncode, _first_error(p.stderr))
        return p

    def js(*argv, tok=None):
        # Flags must follow the (sub)command words and precede the positional arguments.
        n = 0
        while n < len(argv) and argv[n] in COMMAND_WORDS:
            n += 1
        p = bao(*argv[:n], "-format=json", *argv[n:], tok=tok)
        return json.loads(p.stdout) if p.stdout.strip() else None

    def fails(*argv, tok=None):
        p = bao(*argv, tok=tok, expect_ok=False)
        return p.returncode != 0, _first_error(p.stderr)

    def expect(condition, message):
        if not condition:
            raise AssertionError(message)

    def deleted_read(p, *flags):
        r = bao("kv", "get", "-format=json", "-mount=secret", *flags, p, expect_ok=False)
        expect(r.stdout.strip(), "no output for a deleted version (exit %d): %s" % (r.returncode, _first_error(r.stderr)))
        return json.loads(r.stdout)["data"]

    def step(name, gateway_only=False):
        def wrap(fn):
            if gateway_only and args.target != "gateway":
                results.append({"step": name, "skipped": True, "detail": "gateway-only step"})
                return fn
            try:
                results.append({"step": name, "passed": True, "detail": fn() or ""})
            except Exception as ex:  # noqa: BLE001
                results.append({"step": name, "passed": False, "detail": type(ex).__name__ + ": " + str(ex)[:300]})
            return fn
        return wrap

    @step("health")
    def _():
        h = js("read", "sys/health")
        # `bao read` of sys/health returns the raw object as data.
        data = h.get("data", h)
        expect(data["initialized"] is True and data["sealed"] is False, "not initialized/unsealed")
        return "initialized, unsealed"

    @step("seal_status")
    def _():
        # `status` exits 0 when unsealed, 2 when sealed, 1 on error.
        p = bao("status", "-format=json", expect_ok=False)
        expect(p.returncode == 0, "exit %d: %s" % (p.returncode, _first_error(p.stderr)))
        s = json.loads(p.stdout)
        expect(s["initialized"] is True and s["sealed"] is False, "not initialized/unsealed")
        return "unsealed (exit 0)"

    @step("lookup_self")
    def _():
        d = js("token", "lookup")["data"]
        expect("policies" in d, "no policies")
        return "authenticated"

    @step("mount_info")
    def _():
        d = js("read", "sys/mounts/secret")["data"]
        expect(d["type"] == "kv" and str(d["options"]["version"]) == "2", "not kv v2")
        return "kv v2"

    @step("create_cas0")
    def _():
        d = js("kv", "put", "-mount=secret", "-cas=0", path, "a=1")["data"]
        expect(d["version"] == 1, "version")
        return "version 1"

    @step("read")
    def _():
        d = js("kv", "get", "-mount=secret", path)["data"]
        expect(d["data"] == {"a": "1"} and d["metadata"]["version"] == 1, "value/version")
        return "value matches"

    @step("cas_conflict_refused")
    def _():
        failed, err = fails("kv", "put", "-mount=secret", "-cas=0", path, "a=x")
        expect(failed, "cas=0 on an existing secret was accepted")
        expect("check-and-set" in err, "unexpected error: " + err)
        return "refused"

    @step("update_cas1")
    def _():
        d = js("kv", "put", "-mount=secret", "-cas=1", path, "a=2", "b=keep")["data"]
        expect(d["version"] == 2, "version")
        return "version 2"

    @step("read_version_1")
    def _():
        d = js("kv", "get", "-mount=secret", "-version=1", path)["data"]
        expect(d["data"] == {"a": "1"}, "old version differs")
        return "version 1 intact"

    @step("patch")
    def _():
        # The CLI sends HTTP PATCH with application/merge-patch+json (its default -method=patch).
        js("kv", "patch", "-mount=secret", path, "a=3")
        d = js("kv", "get", "-mount=secret", path)["data"]
        expect(d["data"] == {"a": "3", "b": "keep"} and d["metadata"]["version"] == 3, "patched value/version")
        return "version 3, merged (HTTP PATCH)"

    @step("list")
    def _():
        keys = js("kv", "list", "-mount=secret", args.prefix)
        expect("app" in keys, "not listed")
        return "listed"

    @step("metadata")
    def _():
        d = js("kv", "metadata", "get", "-mount=secret", path)["data"]
        expect(d["current_version"] == 3 and sorted(d["versions"]) == ["1", "2", "3"], "metadata")
        return "3 versions"

    @step("soft_delete_latest")
    def _():
        bao("kv", "delete", "-mount=secret", path)
        # Vault answers 404 with a body; the CLI shows the deleted version's metadata with no data.
        d = deleted_read(path)
        expect(d["data"] is None and d["metadata"]["deletion_time"], "deleted version still readable")
        return "data null, deletion_time set"

    @step("undelete")
    def _():
        bao("kv", "undelete", "-mount=secret", "-versions=3", path)
        d = js("kv", "get", "-mount=secret", path)["data"]
        expect(d["data"]["a"] == "3", "value after undelete")
        return "restored"

    @step("delete_versions")
    def _():
        bao("kv", "delete", "-mount=secret", "-versions=1", path)
        d = deleted_read(path, "-version=1")
        expect(d["data"] is None and d["metadata"]["deletion_time"], "version 1 still readable")
        return "version 1 deleted"

    @step("destroy_versions")
    def _():
        bao("kv", "destroy", "-mount=secret", "-versions=2", path)
        d = js("kv", "metadata", "get", "-mount=secret", path)["data"]
        expect(d["versions"]["2"]["destroyed"] is True, "not destroyed")
        return "version 2 destroyed"

    @step("config")
    def _():
        d = js("read", "secret/config")["data"]
        expect(d["cas_required"] is False, "cas_required")
        return "cas_required false"

    @step("delete_metadata")
    def _():
        bao("kv", "metadata", "delete", "-mount=secret", path)
        failed, _ = fails("kv", "metadata", "get", "-mount=secret", path)
        expect(failed, "metadata still readable")
        return "gone"

    @step("scoped_token_denied")
    def _():
        # The CLI's preflight (sys/internal/ui/mounts) is already refused with 403 for a mount outside the policy.
        failed, err = fails("kv", "get", "-mount=secret", path, tok=scoped_token)
        expect(failed and ("permission denied" in err or "returned 403" in err), "scoped token not denied: " + err)
        return "403"

    @step("bad_token_denied")
    def _():
        failed, err = fails("token", "lookup", tok="hvs.invalid-token-for-interop")
        expect(failed and "permission denied" in err, "bad token not denied: " + err)
        return "permission denied"

    @step("write_once_mount", gateway_only=True)
    def _():
        once = args.prefix + "-principal"
        js("kv", "put", "-mount=tde", once, "key=QUJD")
        failed, err = fails("kv", "put", "-mount=tde", once, "key=REVG")
        expect(failed and "check-and-set" in err, "write-once secret overwritten: " + err)
        d = js("kv", "get", "-mount=tde", once)["data"]
        expect(d["data"] == {"key": "QUJD"}, "value changed")
        return "second write refused"

    for r in results:
        print(json.dumps(r))
    executed = [r for r in results if not r.get("skipped")]
    passed = all(r["passed"] for r in executed)
    version = subprocess.run([args.bao, "version"], capture_output=True, text=True).stdout.strip().split(" (")[0]
    print(json.dumps({"summary": True, "client": version, "target": args.target, "passed": passed,
                      "steps": len(executed), "skipped": len(results) - len(executed)}))
    return 0 if passed else 1


COMMAND_WORDS = {"kv", "put", "get", "patch", "list", "metadata", "delete", "undelete", "destroy", "read", "token", "lookup"}


class CliError(Exception):
    def __init__(self, code, message):
        super().__init__(f"exit {code}: {message}")


def _first_error(stderr):
    """The CLI's error text without echoed data: the first non-empty line plus any `* ...` server error lines."""
    lines = [l.strip() for l in (stderr or "").splitlines() if l.strip()]
    keep = [l for l in lines if l.startswith("*") or l.startswith("Error")][:3] or lines[:1]
    return " | ".join(keep)[:300]


if __name__ == "__main__":
    sys.exit(main())
