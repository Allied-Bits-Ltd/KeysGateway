"""Transit interoperability check with hvac (a test tool, never a gateway dependency).

Calls every `client.secrets.transit` method for the Transit endpoints the gateway supports, single and with
`batch_input`: create_key, read_key, list_keys, encrypt_data, decrypt_data, rotate_key, rewrap_data, generate_data_key,
update_key_configuration and delete_key. The same scenario passes against the gateway and against reference Vault and
OpenBao dev servers.

The token comes from KG_VAULT_TOKEN, never the command line. Nothing secret is printed: each step reports its name,
whether it passed, a short non-secret detail, and the field names of the response `data` (so that runs against
different servers compare).

Output: one JSON object per line per step, then a summary line.
"""

import argparse
import base64
import json
import os
import sys
import traceback
import uuid
from importlib import metadata

import hvac
from hvac import exceptions


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--addr", required=True)
    parser.add_argument("--cacert", default=None)
    parser.add_argument("--target", choices=["gateway", "openbao", "vault"], required=True)
    parser.add_argument("--prefix", default="hvac")
    args = parser.parse_args()

    client = hvac.Client(url=args.addr, token=os.environ["KG_VAULT_TOKEN"], verify=args.cacert or True)
    transit = client.secrets.transit
    key = "%s-%s" % (args.prefix, uuid.uuid4().hex[:8])
    auto = key + "-auto"
    results = []
    state = {}

    def step(name):
        def wrap(fn):
            try:
                detail, data = fn()
                fields = ",".join(sorted(data.keys())) if isinstance(data, dict) else ""
                results.append({"step": name, "passed": True, "detail": detail, "fields": fields})
            except Exception as ex:  # noqa: BLE001 - every failure is reported as the step's result
                results.append({"step": name, "passed": False, "detail": type(ex).__name__ + ": " + _safe(ex)})
                if os.environ.get("KG_VAULT_TRACE"):
                    traceback.print_exc(file=sys.stderr)
            return fn
        return wrap

    def expect(condition, message):
        if not condition:
            raise AssertionError(message)

    def expect_error(exc_type, fn, text):
        try:
            fn()
        except exc_type as ex:
            expect(text in str(ex), "error text: " + _safe(ex))
            return
        raise AssertionError("no %s raised" % exc_type.__name__)

    def version_of(ciphertext):
        expect(ciphertext.startswith("vault:v"), "not a vault ciphertext")
        return int(ciphertext.split(":")[1][1:])

    def b64(text):
        return base64.b64encode(text.encode()).decode()

    plain = b64("transit hvac interop")

    @step("create_key")
    def _():
        r = transit.create_key(name=key, key_type="aes256-gcm96")
        data = r.json()["data"] if hasattr(r, "json") else (r or {}).get("data")
        expect(data and data["latest_version"] == 1, "create answer")
        return "created, latest_version 1", data

    @step("read_key")
    def _():
        data = transit.read_key(name=key)["data"]
        expect(data["type"] == "aes256-gcm96" and data["latest_version"] == 1, "type/latest_version")
        expect(list(data["keys"].keys()) == ["1"] and isinstance(data["keys"]["1"], int), "keys")
        expect(data["auto_rotate_period"] == 0 and data["deletion_allowed"] is False, "settings")
        return "aes256-gcm96, version 1", data

    @step("list_keys")
    def _():
        data = transit.list_keys()["data"]
        expect(key in data["keys"], "key not listed")
        return "listed (HTTP LIST)", data

    @step("encrypt")
    def _():
        data = transit.encrypt_data(name=key, plaintext=plain)["data"]
        expect(version_of(data["ciphertext"]) == 1 and data["key_version"] == 1, "version")
        state["ct1"] = data["ciphertext"]
        return "vault:v1", data

    @step("encrypt_autocreate")
    def _():
        data = transit.encrypt_data(name=auto, plaintext=plain)["data"]
        expect(version_of(data["ciphertext"]) == 1, "version")
        expect(transit.read_key(name=auto)["data"]["type"] == "aes256-gcm96", "auto-created key type")
        return "key created on first encrypt", data

    @step("decrypt")
    def _():
        data = transit.decrypt_data(name=key, ciphertext=state["ct1"])["data"]
        expect(data["plaintext"] == plain, "plaintext differs")
        return "round trip", data

    @step("decrypt_context_ignored")
    def _():
        # A context on a non-derived key is ignored, as Vault does.
        data = transit.decrypt_data(name=key, ciphertext=state["ct1"], context=b64("ctx"))["data"]
        expect(data["plaintext"] == plain, "plaintext differs")
        return "round trip", data

    @step("rotate")
    def _():
        r = transit.rotate_key(name=key)
        data = r.json()["data"] if hasattr(r, "json") else (r or {}).get("data")
        expect(data and data["latest_version"] == 2, "rotate answer")
        return "latest_version 2", data

    @step("read_key_rotated")
    def _():
        data = transit.read_key(name=key)["data"]
        expect(data["latest_version"] == 2 and sorted(data["keys"].keys()) == ["1", "2"], "versions")
        return "versions 1 and 2", data

    @step("encrypt_key_version")
    def _():
        data = transit.encrypt_data(name=key, plaintext=plain, key_version=1)["data"]
        expect(version_of(data["ciphertext"]) == 1, "version")
        return "vault:v1 with key_version 1", data

    @step("rewrap")
    def _():
        data = transit.rewrap_data(name=key, ciphertext=state["ct1"])["data"]
        expect(version_of(data["ciphertext"]) == 2 and data["key_version"] == 2, "version")
        back = transit.decrypt_data(name=key, ciphertext=data["ciphertext"])["data"]
        expect(back["plaintext"] == plain, "rewrapped plaintext differs")
        state["ct2"] = data["ciphertext"]
        return "v1 -> v2, round trip", data

    @step("rewrap_key_version")
    def _():
        data = transit.rewrap_data(name=key, ciphertext=state["ct2"], key_version=1)["data"]
        expect(version_of(data["ciphertext"]) == 1, "version")
        return "v2 -> v1 with key_version 1", data

    @step("datakey_plaintext")
    def _():
        data = transit.generate_data_key(name=key, key_type="plaintext")["data"]
        expect(len(base64.b64decode(data["plaintext"])) == 32 and version_of(data["ciphertext"]) == 2, "data key")
        back = transit.decrypt_data(name=key, ciphertext=data["ciphertext"])["data"]
        expect(back["plaintext"] == data["plaintext"], "wrapped data key differs")
        return "32-byte data key, unwraps", data

    @step("datakey_wrapped")
    def _():
        data = transit.generate_data_key(name=key, key_type="wrapped", bits=128)["data"]
        expect("plaintext" not in data or not data["plaintext"], "plaintext returned")
        back = transit.decrypt_data(name=key, ciphertext=data["ciphertext"])["data"]
        expect(len(base64.b64decode(back["plaintext"])) == 16, "data key length")
        return "16-byte data key, wrapped only", data

    @step("batch_encrypt")
    def _():
        items = [{"plaintext": b64("one")}, {"plaintext": ""}, {"plaintext": b64("three"), "reference": "r3"}]
        data = transit.encrypt_data(name=key, batch_input=items)["data"]
        res = data["batch_results"]
        expect(len(res) == 3 and all(version_of(r["ciphertext"]) == 2 for r in res), "batch results")
        expect(res[2].get("reference") == "r3", "reference not echoed")
        state["batch"] = [r["ciphertext"] for r in res]
        return "3 items, vault:v2", data

    @step("batch_decrypt")
    def _():
        data = transit.decrypt_data(name=key, batch_input=[{"ciphertext": c} for c in state["batch"]])["data"]
        expect([r.get("plaintext") for r in data["batch_results"]] == [b64("one"), "", b64("three")], "plaintexts")
        return "3 items, round trip", data

    @step("batch_rewrap")
    def _():
        # hvac's rewrap_data takes `ciphertext` positionally; with batch_input it is None and left out.
        data = transit.rewrap_data(name=key, ciphertext=None,
                                   batch_input=[{"ciphertext": state["ct1"]}, {"ciphertext": state["ct2"]}])["data"]
        expect([version_of(r["ciphertext"]) for r in data["batch_results"]] == [2, 2], "versions")
        return "2 items -> v2", data

    @step("batch_partial_failure")
    def _():
        items = [{"ciphertext": state["ct2"]}, {"ciphertext": tamper(state["ct2"])}]
        # Vault answers 400 with an empty `errors` list; the reasons are in the items.
        expect_error(exceptions.InvalidRequest, lambda: transit.decrypt_data(name=key, batch_input=items), "")
        return "InvalidRequest (400)", None

    @step("decrypt_tampered")
    def _():
        expect_error(exceptions.InvalidRequest, lambda: transit.decrypt_data(name=key, ciphertext=tamper(state["ct2"])),
                     "cipher: message authentication failed")
        return "InvalidRequest 'cipher: message authentication failed'", None

    @step("decrypt_missing_key")
    def _():
        expect_error(exceptions.InvalidRequest,
                     lambda: transit.decrypt_data(name=key + "-missing", ciphertext=state["ct2"]), "encryption key not found")
        return "InvalidRequest 'encryption key not found'", None

    @step("read_missing_key")
    def _():
        expect_error(exceptions.InvalidPath, lambda: transit.read_key(name=key + "-missing"), "")
        return "InvalidPath (404)", None

    @step("config_min_decryption")
    def _():
        # hvac itself refuses min_encryption_version equal to min_decryption_version, so only the latter is set.
        transit.update_key_configuration(name=key, min_decryption_version=2)
        data = transit.read_key(name=key)["data"]
        expect(data["min_decryption_version"] == 2, "config not applied")
        expect(list(data["keys"].keys()) == ["2"], "versions below the minimum listed")
        expect_error(exceptions.InvalidRequest, lambda: transit.decrypt_data(name=key, ciphertext=state["ct1"]),
                     "disallowed by policy (too old)")
        return "min_decryption_version 2, v1 refused (too old)", data

    @step("delete_not_allowed")
    def _():
        expect_error(exceptions.InvalidRequest, lambda: transit.delete_key(name=key),
                     "deletion is not allowed for this key")
        return "InvalidRequest 'deletion is not allowed for this key'", None

    @step("delete_key")
    def _():
        for name in (key, auto):
            transit.update_key_configuration(name=name, deletion_allowed=True)
            transit.delete_key(name=name)
            expect_error(exceptions.InvalidPath, lambda n=name: transit.read_key(name=n), "")
        return "deleted, read 404", None

    for r in results:
        print(json.dumps(r))
    passed = all(r["passed"] for r in results)
    print(json.dumps({"summary": True, "client": "hvac " + metadata.version("hvac"),
                      "target": args.target, "passed": passed, "steps": len(results), "skipped": 0}))
    return 0 if passed else 1


def tamper(ciphertext):
    """The same ciphertext with the last byte of its tag flipped (still valid Base64 of the same length)."""
    head, _, payload = ciphertext.rpartition(":")
    raw = bytearray(base64.b64decode(payload))
    raw[-1] ^= 0x01
    return head + ":" + base64.b64encode(bytes(raw)).decode()


def _safe(ex):
    """Exception text without request bodies or tokens: hvac errors carry the server's error strings only."""
    return str(ex).replace("\n", " ")[:300]


if __name__ == "__main__":
    sys.exit(main())
