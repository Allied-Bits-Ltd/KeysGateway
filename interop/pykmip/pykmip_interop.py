"""
Interoperability check: drives a running KeysGateway KMIP listener with the PyKMIP client (test tool only).

Usage (normally invoked by KeysGateway.Kmip.Tests.Interop.PyKmipInteropTests):
    python pykmip_interop.py --host 127.0.0.1 --port 5696 --pki <dir> --version 1.4|2.0

<dir> contains ca.pem, client.pem and client.key (written by TestPki.ExportPem). PyKMIP itself is imported from
a local PyKMIP clone via PYTHONPATH; it is never part of the gateway.

Prints one JSON object with per-step results and exits 0 only if every step passed.
"""

import argparse
import json
import os
import sys
import tempfile
import traceback
import uuid


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--pki", required=True)
    parser.add_argument("--version", choices=["1.4", "2.0"], default="1.4")
    args = parser.parse_args()

    from kmip.core import enums
    from kmip.core import exceptions as core_exceptions
    from kmip.core import objects as cobjects
    from kmip.core.factories import attribute_values as value_factories
    from kmip.core.factories import attributes as attribute_factories
    from kmip.pie import client as pie_client
    from kmip.pie import exceptions as pie_exceptions
    from kmip.pie import objects

    # PyKMIP reads TLS settings from a config file. It does not send SNI or check host names (like pg_tde today);
    # it does verify the server certificate chain against ca.pem (cert_reqs = CERT_REQUIRED).
    conf = tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False)
    conf.write(
        "[client]\n"
        f"host={args.host}\nport={args.port}\n"
        f"certfile={os.path.join(args.pki, 'client.pem')}\n"
        f"keyfile={os.path.join(args.pki, 'client.key')}\n"
        f"ca_certs={os.path.join(args.pki, 'ca.pem')}\n"
        "cert_reqs=CERT_REQUIRED\nssl_version=PROTOCOL_TLS\n"
        "do_handshake_on_connect=True\nsuppress_ragged_eofs=True\n")
    conf.close()

    version = enums.KMIPVersion.KMIP_2_0 if args.version == "2.0" else enums.KMIPVersion.KMIP_1_4
    factory = attribute_factories.AttributeFactory()
    value_factory = value_factories.AttributeValueFactory()
    v2 = args.version == "2.0"
    results = {"version": args.version, "steps": []}
    ok = True

    def step(name, fn):
        nonlocal ok
        try:
            detail = fn()
            results["steps"].append({"step": name, "passed": True, "detail": detail})
        except Exception as e:  # noqa: BLE001 - every failure is reported
            ok = False
            results["steps"].append({"step": name, "passed": False, "error": f"{type(e).__name__}: {e}",
                                     "trace": traceback.format_exc(limit=3)})

    name = "pykmip-" + uuid.uuid4().hex
    key_bytes = bytes(range(32))
    state = {}

    try:
        with pie_client.ProxyKmipClient(config_file=conf.name, kmip_version=version) as c:
            def register():
                key = objects.SymmetricKey(enums.CryptographicAlgorithm.AES, 256, key_bytes, name=name)
                key.cryptographic_usage_masks = [enums.CryptographicUsageMask.ENCRYPT, enums.CryptographicUsageMask.DECRYPT]
                state["uid"] = c.register(key)
                return state["uid"]

            def locate():
                found = c.locate(attributes=[factory.create_attribute(enums.AttributeType.NAME, name)])
                assert found == [state["uid"]], f"locate returned {found}"
                return found

            def get():
                key = c.get(state["uid"])
                assert key.value == key_bytes, "key material differs"
                assert key.cryptographic_algorithm == enums.CryptographicAlgorithm.AES
                assert key.cryptographic_length == 256
                return "identical"

            def get_attributes():
                uid, attrs = c.get_attributes(state["uid"], ["State", "Name", "Cryptographic Length"])
                found = {a.attribute_name.value: a.attribute_value for a in attrs}
                assert uid == state["uid"]
                assert found["State"].value == enums.State.PRE_ACTIVE, found["State"]
                assert found["Cryptographic Length"].value == 256
                return sorted(found)

            def secret_data():
                secret = objects.SecretData(b"s3cret-value", enums.SecretDataType.PASSWORD, name=name + "-pw")
                uid = c.register(secret)
                got = c.get(uid)
                assert got.value == b"s3cret-value"
                return uid

            def opaque():
                obj = objects.OpaqueObject(b"\x01\x02\x03", enums.OpaqueDataType.NONE, name=name + "-opaque")
                uid = c.register(obj)
                assert c.get(uid).value == b"\x01\x02\x03"
                return uid

            def duplicate_name_refused():
                key = objects.SymmetricKey(enums.CryptographicAlgorithm.AES, 256, key_bytes, name=name)
                try:
                    c.register(key)
                except pie_exceptions.KmipOperationFailure as e:
                    return f"{e.status.name}/{e.reason.name}"
                raise AssertionError("duplicate name was accepted")

            def failure(fn):
                # The high-level client raises KmipOperationFailure; calls it routes through send_request_payload
                # (the KMIP 2.0 attribute operations) raise OperationFailure. Both carry the result reason.
                try:
                    fn()
                except (pie_exceptions.KmipOperationFailure, core_exceptions.OperationFailure) as e:
                    return e.reason
                raise AssertionError("the operation unexpectedly succeeded")

            def unsupported_operation_refused():
                # PyKMIP's check() fails on the client side, so MAC (not implemented by the gateway) is used instead.
                reason = failure(lambda: c.mac(b"data", uid=state["uid"], algorithm=enums.CryptographicAlgorithm.HMAC_SHA256))
                assert reason == enums.ResultReason.OPERATION_NOT_SUPPORTED, reason
                return reason.name

            def unknown_object_not_found():
                reason = failure(lambda: c.get("aaaaaaaaaaaaaaaaaaaaaaaaaa"))
                want = enums.ResultReason.OBJECT_NOT_FOUND if v2 else enums.ResultReason.ITEM_NOT_FOUND
                assert reason == want, reason
                return reason.name

            def locate_name(n):
                return c.locate(attributes=[factory.create_attribute(enums.AttributeType.NAME, n)])

            def create():
                state["created"] = c.create(enums.CryptographicAlgorithm.AES, 256, name=name + "-created",
                                            cryptographic_usage_mask=[enums.CryptographicUsageMask.ENCRYPT,
                                                                      enums.CryptographicUsageMask.DECRYPT])
                key = c.get(state["created"])
                assert len(key.value) == 32 and key.cryptographic_length == 256
                return state["created"]

            def attr_values(uid, names):
                _, attrs = c.get_attributes(uid, names)
                return {a.attribute_name.value: a.attribute_value for a in attrs}

            def activate():
                c.activate(state["created"])
                assert attr_values(state["created"], ["State"])["State"].value == enums.State.ACTIVE
                reason = failure(lambda: c.activate(state["created"]))
                want = enums.ResultReason.WRONG_KEY_LIFECYCLE_STATE if v2 else enums.ResultReason.ILLEGAL_OPERATION
                assert reason == want, reason
                return reason.name

            def get_attribute_list():
                names = c.get_attribute_list(state["created"])
                for required in ("State", "Name", "Cryptographic Length", "Activation Date"):
                    assert required in names, names
                return len(names)

            def modify_and_delete_name():
                if v2:
                    current = cobjects.CurrentAttribute(attribute=value_factory.create_attribute_value(
                        enums.AttributeType.NAME, name + "-created"))
                    new = cobjects.NewAttribute(attribute=value_factory.create_attribute_value(
                        enums.AttributeType.NAME, name + "-renamed"))
                    c.modify_attribute(unique_identifier=state["created"], current_attribute=current, new_attribute=new)
                else:
                    c.modify_attribute(unique_identifier=state["created"],
                                       attribute=factory.create_attribute(enums.AttributeType.NAME, name + "-renamed", 0))
                assert locate_name(name + "-created") == []
                assert locate_name(name + "-renamed") == [state["created"]]
                if v2:
                    c.delete_attribute(unique_identifier=state["created"], current_attribute=cobjects.CurrentAttribute(
                        attribute=value_factory.create_attribute_value(enums.AttributeType.NAME, name + "-renamed")))
                else:
                    c.delete_attribute(unique_identifier=state["created"], attribute_name="Name", attribute_index=0)
                assert locate_name(name + "-renamed") == []
                return "renamed and deleted"

            def read_only_refused():
                if v2:
                    reason = failure(lambda: c.set_attribute(unique_identifier=state["created"],
                                                             attribute_name="Cryptographic Length", attribute_value=128))
                    assert reason == enums.ResultReason.ATTRIBUTE_READ_ONLY, reason
                else:
                    reason = failure(lambda: c.modify_attribute(
                        unique_identifier=state["created"],
                        attribute=factory.create_attribute(enums.AttributeType.STATE, enums.State.COMPROMISED)))
                    assert reason == enums.ResultReason.PERMISSION_DENIED, reason
                return reason.name

            def revoke_and_destroy():
                reason = failure(lambda: c.destroy(state["created"]))
                assert reason == enums.ResultReason.PERMISSION_DENIED, reason  # Active objects cannot be destroyed
                c.revoke(enums.RevocationReasonCode.CESSATION_OF_OPERATION, state["created"], revocation_message="rotated")
                assert attr_values(state["created"], ["State"])["State"].value == enums.State.DEACTIVATED
                c.destroy(state["created"])
                assert attr_values(state["created"], ["State"])["State"].value == enums.State.DESTROYED
                reason = failure(lambda: c.get(state["created"]))
                want = enums.ResultReason.OBJECT_DESTROYED if v2 else enums.ResultReason.ILLEGAL_OPERATION
                assert reason == want, reason
                return reason.name

            def compromise_then_destroy():
                uid = c.create(enums.CryptographicAlgorithm.AES, 128)
                c.revoke(enums.RevocationReasonCode.KEY_COMPROMISE, uid)
                assert attr_values(uid, ["State"])["State"].value == enums.State.COMPROMISED
                c.destroy(uid)
                assert attr_values(uid, ["State"])["State"].value == enums.State.DESTROYED_COMPROMISED
                return uid

            def name_reusable_after_destroy():
                first = c.register(objects.SymmetricKey(enums.CryptographicAlgorithm.AES, 128, bytes(16), name=name + "-reuse"))
                c.destroy(first)
                second = c.register(objects.SymmetricKey(enums.CryptographicAlgorithm.AES, 128, bytes(16), name=name + "-reuse"))
                found = locate_name(name + "-reuse")
                assert found == [second], found
                return second

            def query():
                result = c.proxy.query(query_functions=[enums.QueryFunction.QUERY_OPERATIONS, enums.QueryFunction.QUERY_OBJECTS,
                                                        enums.QueryFunction.QUERY_SERVER_INFORMATION])
                assert result.result_status.value == enums.ResultStatus.SUCCESS, result.result_reason
                def raw(v):
                    v = getattr(v, "value", v)
                    return getattr(v, "value", v)

                ops = [raw(o) for o in result.operations]
                for required in (enums.Operation.CREATE, enums.Operation.REGISTER, enums.Operation.GET, enums.Operation.DESTROY,
                                 enums.Operation.QUERY, enums.Operation.DISCOVER_VERSIONS):
                    assert required.value in ops, ops
                assert enums.ObjectType.SYMMETRIC_KEY.value in [raw(t) for t in result.object_types]
                assert raw(result.vendor_identification) == "KeysGateway", result.vendor_identification
                return sorted(enums.Operation(o).name for o in ops)

            def discover_versions():
                from kmip.core.messages.contents import ProtocolVersion
                result = c.proxy.discover_versions(protocol_versions=[ProtocolVersion(1, 4), ProtocolVersion(1, 2)])
                assert result.result_status.value == enums.ResultStatus.SUCCESS, result.result_reason
                got = [(v.major, v.minor) for v in result.protocol_versions]
                assert got == [(1, 4), (1, 2)], got
                everything = [(v.major, v.minor) for v in c.proxy.discover_versions().protocol_versions]
                assert everything[0] == (2, 0) and (1, 0) in everything, everything
                return got

            for n, f in [("register", register), ("locate", locate), ("get", get), ("get_attributes", get_attributes),
                         ("secret_data", secret_data), ("opaque_object", opaque), ("duplicate_name_refused", duplicate_name_refused),
                         ("unsupported_operation_refused", unsupported_operation_refused),
                         ("unknown_object_not_found", unknown_object_not_found),
                         ("create", create), ("activate", activate), ("get_attribute_list", get_attribute_list),
                         ("modify_and_delete_name", modify_and_delete_name), ("read_only_refused", read_only_refused),
                         ("revoke_and_destroy", revoke_and_destroy), ("compromise_then_destroy", compromise_then_destroy),
                         ("name_reusable_after_destroy", name_reusable_after_destroy),
                         ("query", query), ("discover_versions", discover_versions)]:
                step(n, f)
    except Exception as e:  # noqa: BLE001
        ok = False
        results["connection_error"] = f"{type(e).__name__}: {e}"
    finally:
        os.unlink(conf.name)

    results["passed"] = ok
    print(json.dumps(results, indent=1, default=str))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
