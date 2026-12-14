"""Transit interoperability check with the HashiCorp `vault` and OpenBao `bao` CLIs (test tools, never gateway
dependencies).

Runs one Transit scenario through `write`, `read`, `list` and `delete` on the mount `transit`: create, read and list
keys, encrypt, decrypt, rotate, rewrap, datakey, batches through `write ... -` (JSON on stdin), config and delete. The
same scenario passes against the gateway and against reference Vault and OpenBao dev servers.

The token comes from KG_VAULT_TOKEN and is handed to the CLI through BAO_TOKEN / VAULT_TOKEN in its environment, never
on its command line. The CLI's stdout is parsed, never printed; stderr is reduced to its error lines. Plaintext and
ciphertext are passed as `key=value` arguments of the CLI (they are test values of this run, never secrets).

Output: one JSON object per line per step ({"step", "passed", "detail", "fields"}), then a summary line. `fields` lists
the field names of the step's response `data`, so runs against different servers compare.
"""

import argparse
import base64
import json
import os
import subprocess
import sys
import uuid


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
    key = "%s-%s" % (args.prefix, uuid.uuid4().hex[:8])
    results = []
    state = {}

    def cli(*argv, stdin=None, expect_ok=True):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("BAO_", "VAULT_"))}
        # The bao and vault CLIs read BAO_* and VAULT_* respectively; set both.
        for pfx in ("BAO_", "VAULT_"):
            env[pfx + "ADDR"] = args.addr
            env[pfx + "TOKEN"] = token
            if args.cacert:
                env[pfx + "CACERT"] = args.cacert
        p = subprocess.run([args.bao, *argv], env=env, input=stdin, capture_output=True, text=True, timeout=600)
        if expect_ok and p.returncode != 0:
            raise CliError(p.returncode, _first_error(p.stderr))
        return p

    def js(*argv, stdin=None):
        """Runs `<cli> <command> -format=json <args...>` and returns the parsed output."""
        p = cli(argv[0], "-format=json", *argv[1:], stdin=stdin)
        return json.loads(p.stdout) if p.stdout.strip() else None

    def fails(*argv, stdin=None):
        p = cli(argv[0], "-format=json", *argv[1:], stdin=stdin, expect_ok=False)
        return p.returncode != 0, _first_error(p.stderr), p.stdout

    def expect(condition, message):
        if not condition:
            raise AssertionError(message)

    def step(name):
        def wrap(fn):
            try:
                detail, data = fn()
                fields = ",".join(sorted(data.keys())) if isinstance(data, dict) else ""
                results.append({"step": name, "passed": True, "detail": detail, "fields": fields})
            except Exception as ex:  # noqa: BLE001 - every failure is reported as the step's result
                results.append({"step": name, "passed": False, "detail": type(ex).__name__ + ": " + str(ex)[:300]})
            return fn
        return wrap

    def version_of(ciphertext):
        expect(ciphertext.startswith("vault:v"), "not a vault ciphertext")
        return int(ciphertext.split(":")[1][1:])

    def b64(text):
        return base64.b64encode(text.encode()).decode()

    plain = b64("transit cli interop")

    @step("create_key")
    def _():
        # `write` without data needs -f; the CLI then sends an empty JSON object.
        out = js("write", "-f", "transit/keys/" + key)
        data = (out or {}).get("data") or {}
        expect(data.get("latest_version") == 1, "latest_version after create: %r" % data.get("latest_version"))
        return "created, latest_version 1", data

    @step("read_key")
    def _():
        data = js("read", "transit/keys/" + key)["data"]
        expect(data["type"] == "aes256-gcm96" and data["latest_version"] == 1, "type/latest_version")
        expect(list(data["keys"].keys()) == ["1"] and isinstance(data["keys"]["1"], int), "keys")
        return "aes256-gcm96, version 1", data

    @step("list_keys")
    def _():
        keys = js("list", "transit/keys")
        expect(key in keys, "key not listed")
        return "listed", None

    @step("encrypt")
    def _():
        data = js("write", "transit/encrypt/" + key, "plaintext=" + plain)["data"]
        expect(version_of(data["ciphertext"]) == 1 and data["key_version"] == 1, "version")
        state["ct1"] = data["ciphertext"]
        return "vault:v1", data

    @step("decrypt")
    def _():
        data = js("write", "transit/decrypt/" + key, "ciphertext=" + state["ct1"])["data"]
        expect(data["plaintext"] == plain, "plaintext differs")
        return "round trip", data

    @step("rotate")
    def _():
        out = js("write", "-f", "transit/keys/%s/rotate" % key)
        data = (out or {}).get("data") or {}
        expect(data.get("latest_version") == 2, "latest_version after rotate: %r" % data.get("latest_version"))
        return "latest_version 2", data

    @step("read_key_rotated")
    def _():
        data = js("read", "transit/keys/" + key)["data"]
        expect(data["latest_version"] == 2 and sorted(data["keys"].keys()) == ["1", "2"], "versions")
        return "versions 1 and 2", data

    @step("encrypt_key_version")
    def _():
        # The CLI sends every key=value as a JSON string: "key_version": "1".
        data = js("write", "transit/encrypt/" + key, "plaintext=" + plain, "key_version=1")["data"]
        expect(version_of(data["ciphertext"]) == 1, "version")
        return "vault:v1 with key_version=1 (a string)", data

    @step("rewrap")
    def _():
        data = js("write", "transit/rewrap/" + key, "ciphertext=" + state["ct1"])["data"]
        expect(version_of(data["ciphertext"]) == 2 and data["key_version"] == 2, "version")
        back = js("write", "transit/decrypt/" + key, "ciphertext=" + data["ciphertext"])["data"]
        expect(back["plaintext"] == plain, "rewrapped plaintext differs")
        state["ct2"] = data["ciphertext"]
        return "v1 -> v2, round trip", data

    @step("datakey_plaintext")
    def _():
        data = js("write", "-f", "transit/datakey/plaintext/" + key)["data"]
        expect(len(base64.b64decode(data["plaintext"])) == 32, "data key length")
        back = js("write", "transit/decrypt/" + key, "ciphertext=" + data["ciphertext"])["data"]
        expect(back["plaintext"] == data["plaintext"], "wrapped data key differs")
        return "32-byte data key, unwraps", data

    @step("datakey_wrapped")
    def _():
        data = js("write", "transit/datakey/wrapped/" + key, "bits=512")["data"]
        expect("plaintext" not in data or data["plaintext"] in (None, ""), "plaintext returned")
        back = js("write", "transit/decrypt/" + key, "ciphertext=" + data["ciphertext"])["data"]
        expect(len(base64.b64decode(back["plaintext"])) == 64, "data key length")
        return "64-byte data key, wrapped only", data

    @step("batch_encrypt")
    def _():
        items = [{"plaintext": b64("one")}, {"plaintext": ""}, {"plaintext": b64("three"), "reference": "r3"}]
        data = js("write", "transit/encrypt/" + key, "-", stdin=json.dumps({"batch_input": items}))["data"]
        res = data["batch_results"]
        expect(len(res) == 3 and all(version_of(r["ciphertext"]) == 2 for r in res), "batch results")
        expect(res[2].get("reference") == "r3", "reference not echoed")
        state["batch"] = [r["ciphertext"] for r in res]
        return "3 items, vault:v2", data

    @step("batch_decrypt")
    def _():
        items = [{"ciphertext": c} for c in state["batch"]]
        data = js("write", "transit/decrypt/" + key, "-", stdin=json.dumps({"batch_input": items}))["data"]
        got = [r.get("plaintext") for r in data["batch_results"]]
        expect(got == [b64("one"), "", b64("three")], "batch plaintexts differ")
        return "3 items, round trip", data

    @step("batch_rewrap")
    def _():
        items = [{"ciphertext": state["ct1"]}, {"ciphertext": state["ct2"]}]
        data = js("write", "transit/rewrap/" + key, "-", stdin=json.dumps({"batch_input": items}))["data"]
        expect([version_of(r["ciphertext"]) for r in data["batch_results"]] == [2, 2], "versions")
        return "2 items -> v2", data

    @step("batch_partial_failure")
    def _():
        items = [{"ciphertext": state["ct2"]}, {"ciphertext": tamper(state["ct2"])}]
        # Vault answers 400 with an empty `errors` list (the reasons are in the items); the CLI shows only the status.
        p = cli("write", "-format=json", "transit/decrypt/" + key, "-", stdin=json.dumps({"batch_input": items}),
                expect_ok=False)
        expect(p.returncode != 0, "a batch with a tampered item succeeded")
        expect("Code: 400" in p.stderr, "status: " + _first_error(p.stderr))
        return "400 (item errors only in the body)", None

    @step("decrypt_tampered")
    def _():
        failed, err, _ = fails("write", "transit/decrypt/" + key, "ciphertext=" + tamper(state["ct2"]))
        expect(failed and "message authentication failed" in err, "error: " + err)
        return "400 'cipher: message authentication failed'", None

    @step("config_min_decryption")
    def _():
        js("write", "transit/keys/%s/config" % key, "min_decryption_version=2")
        data = js("read", "transit/keys/" + key)["data"]
        expect(data["min_decryption_version"] == 2 and list(data["keys"].keys()) == ["2"], "config not applied")
        failed, err, _ = fails("write", "transit/decrypt/" + key, "ciphertext=" + state["ct1"])
        expect(failed and "disallowed by policy (too old)" in err, "v1 ciphertext not refused: " + err)
        return "min_decryption_version 2, v1 refused (too old)", data

    @step("delete_not_allowed")
    def _():
        failed, err, _ = fails("delete", "transit/keys/" + key)
        expect(failed and "deletion is not allowed for this key" in err, "error: " + err)
        return "400 'deletion is not allowed for this key'", None

    @step("delete_key")
    def _():
        js("write", "transit/keys/%s/config" % key, "deletion_allowed=true")
        cli("delete", "transit/keys/" + key)
        p = cli("read", "-format=json", "transit/keys/" + key, expect_ok=False)
        expect(p.returncode != 0, "deleted key still readable")
        return "deleted, read finds nothing", None

    for r in results:
        print(json.dumps(r))
    passed = all(r["passed"] for r in results)
    version = subprocess.run([args.bao, "version"], capture_output=True, text=True).stdout.strip().split(" (")[0]
    print(json.dumps({"summary": True, "client": version, "target": args.target, "passed": passed,
                      "steps": len(results), "skipped": 0}))
    return 0 if passed else 1


def tamper(ciphertext):
    """The same ciphertext with the last byte of its tag flipped (still valid Base64 of the same length)."""
    head, _, payload = ciphertext.rpartition(":")
    raw = bytearray(base64.b64decode(payload))
    raw[-1] ^= 0x01
    return head + ":" + base64.b64encode(bytes(raw)).decode()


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
