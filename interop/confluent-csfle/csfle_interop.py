"""Confluent client-side field-level encryption (CSFLE) against the gateway's Transit engine. Test tool only.

The Confluent Python client's ENCRYPT rule with the HashiCorp Vault KMS driver wraps each data encryption key (DEK)
with the Transit key behind the KEK (`encrypt` on the gateway) and unwraps it when reading (`decrypt`).

Schema Registry: the community Schema Registry drops rule sets ("RuleSets are only supported by Confluent Enterprise
and Confluent Cloud"), so this tool uses the client's in-memory registry (`mock://`) for the schema, the KEK and the
DEK. Kafka is real. The writer and the reader each get their own rule executor and DEK registry client; the reader's
registry receives only what a shared DEK registry would hold (the KEK's KMS type and key ID, and the wrapped DEK), so
the reader has to unwrap the DEK through the gateway, as a consumer in another process would.

Steps: register the schema with an ENCRYPT rule on the field tagged PII; produce one record to Kafka; check the DEK
is wrapped by the gateway; consume the record raw (field encrypted) and through the deserializer (field decrypted).

Environment: KG_KAFKA (bootstrap servers), KG_KMS_KEY_ID (the Transit key's URL, e.g.
https://<gateway>/transit/keys/csfle), KG_TOPIC, VAULT_TOKEN (gateway token with Encrypt and Decrypt), VAULT_CACERT
(CA file of the gateway certificate).

Each step prints its name, ok/FAIL and a short detail. Tokens, field values and ciphertexts are never printed: only
lengths and the key version from the wrapped DEK's "vault:v<N>:" header.
"""

import base64
import json
import os
import secrets
import sys
import time

from confluent_kafka import Consumer, Producer
from confluent_kafka.schema_registry import Rule, RuleKind, RuleMode, RuleParams, RuleSet, Schema
from confluent_kafka.schema_registry import SchemaRegistryClient
from confluent_kafka.schema_registry.avro import AvroDeserializer, AvroSerializer
from confluent_kafka.schema_registry.rule_registry import RuleRegistry
from confluent_kafka.schema_registry.rules.encryption.encrypt_executor import FieldEncryptionExecutor
from confluent_kafka.schema_registry.rules.encryption.hcvault.hcvault_driver import HcVaultKmsDriver
from confluent_kafka.serialization import MessageField, SerializationContext

KEK_NAME = "kg-csfle-kek"
SCHEMA = {
    "type": "record",
    "name": "Customer",
    "namespace": "keysgateway.interop",
    "fields": [
        {"name": "id", "type": "string"},
        {"name": "name", "type": "string"},
        {"name": "ssn", "type": "string", "confluent:tags": ["PII"]},
    ],
}

failed = False


def step(name, ok, detail=""):
    global failed
    failed = failed or not ok
    print(f"{name:<18} {'ok' if ok else 'FAIL':<4} {detail}", flush=True)


def env(name):
    value = os.environ.get(name)
    if not value:
        sys.exit(f"{name} must be set")
    return value


def rule_registry():
    registry = RuleRegistry()
    executor = FieldEncryptionExecutor()
    registry.register_executor(executor)
    return registry, executor


def read_raw(topic, record_id):
    consumer = Consumer({
        "bootstrap.servers": env("KG_KAFKA"),
        "group.id": f"kg-csfle-{record_id}",
        "auto.offset.reset": "earliest",
        "enable.auto.commit": False,
    })
    consumer.subscribe([topic])
    deadline = time.monotonic() + 60
    try:
        while time.monotonic() < deadline:
            msg = consumer.poll(1.0)
            if msg is not None and not msg.error() and msg.key() == record_id.encode():
                return msg.value()
    finally:
        consumer.close()
    return None


def run():
    topic = env("KG_TOPIC")
    subject = f"{topic}-value"
    sr = SchemaRegistryClient.new_client({"url": "mock://kg-csfle"})

    rule = Rule(
        "kg-encrypt-pii", "", RuleKind.TRANSFORM, RuleMode.WRITEREAD, "ENCRYPT", ["PII"],
        RuleParams({
            "encrypt.kek.name": KEK_NAME,
            "encrypt.kms.type": "hcvault",
            "encrypt.kms.key.id": env("KG_KMS_KEY_ID"),
        }),
        None, None, "ERROR,NONE", False,
    )
    schema_id = sr.register_schema(subject, Schema(json.dumps(SCHEMA), "AVRO", [], None, RuleSet(None, [rule])))
    step("register", schema_id > 0, f"subject {subject}, ENCRYPT rule on PII, KEK {KEK_NAME}, KMS type hcvault")

    # Writer: wraps a new DEK with the gateway (Transit encrypt) and encrypts the field.
    writer_rules, writer = rule_registry()
    serializer = AvroSerializer(sr, None, conf={"auto.register.schemas": False, "use.latest.version": True},
                                rule_registry=writer_rules)
    record_id = secrets.token_hex(8)
    ssn = secrets.token_hex(12)
    # The serializer replaces the field in the dict it is given with the field's ciphertext, so keep the value.
    record = {"id": record_id, "name": "interop", "ssn": ssn}
    value = serializer(record, SerializationContext(topic, MessageField.VALUE))
    producer = Producer({"bootstrap.servers": env("KG_KAFKA")})
    delivered = []
    producer.produce(topic, key=record_id.encode(), value=value,
                     on_delivery=lambda err, msg: delivered.append(err is None))
    producer.flush(30)
    step("produce", delivered == [True], f"topic {topic}, value {len(value)} bytes")

    kek = writer.executor.client.get_kek(KEK_NAME)
    dek = writer.executor.client.get_dek(KEK_NAME, subject)
    wrapped = base64.b64decode(dek.encrypted_key_material or "")
    parts = wrapped.split(b":")
    version = parts[1][1:].decode() if wrapped.startswith(b"vault:v") and len(parts) > 2 else "none"
    step("wrapped dek", version.isdigit(),
         f"DEK for {subject} wrapped by the gateway: {len(wrapped)} bytes, Transit key version {version}")

    raw = read_raw(topic, record_id)
    if raw is None:
        step("consume raw", False, "record not found")
        return
    step("consume raw", ssn.encode() not in raw and b"interop" in raw,
         f"{len(raw)} bytes from Kafka; field ssn encrypted (plaintext absent), field name in clear")

    # Reader: its own executor and DEK registry, holding only the KEK and the wrapped DEK, so it must unwrap the DEK
    # through the gateway (Transit decrypt).
    reader_rules, reader = rule_registry()
    deserializer = AvroDeserializer(sr, rule_registry=reader_rules)
    reader.executor.client.register_kek(kek.name, kek.kms_type, kek.kms_key_id, kek.shared)
    reader.executor.client.register_dek(KEK_NAME, subject, dek.encrypted_key_material)
    got = deserializer(raw, SerializationContext(topic, MessageField.VALUE))
    ok = got is not None and got.get("ssn") == ssn and got.get("id") == record_id
    step("consume decrypted", ok, f"field ssn decrypted by a reader that unwrapped the DEK itself, equal={ok}")


def main():
    HcVaultKmsDriver.register()
    try:
        run()
    except Exception as e:  # the step fails with the exception type on stdout; the traceback goes to stderr
        step("run", False, f"{type(e).__module__}.{type(e).__name__}")
        raise
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
