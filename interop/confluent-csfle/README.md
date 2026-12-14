# Confluent CSFLE interoperability

Confluent's client-side field-level encryption (CSFLE) encrypts tagged record fields in the producer with a data
encryption key (DEK) and wraps the DEK with a key encryption key (KEK) in a KMS. With the HashiCorp Vault KMS driver
the KEK is a Transit key: the client calls `encrypt` to wrap a new DEK and `decrypt` to unwrap it. This run uses the
Confluent Python client against the gateway's Transit engine. These are test tools only; nothing here is a gateway
dependency, and the client is installed only in its container.

| Component | Version |
|---|---|
| Client | `confluent-kafka[avro,schemaregistry,rules]` 2.16.2 (Tink 1.16.1, hvac 2.4.0, fastavro 1.14.0; the full list is in `/app/pip-freeze.txt` in the image) |
| Client image base | `python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7` (Python 3.13.18) |
| Kafka | `apache/kafka:4.4.0@sha256:833b867a9585a141da455dc2b57431c65cbccb27f11c91f694444cca9f777e0f` (single node, KRaft) |

## Files

- `Dockerfile`, `requirements.txt`: the client image (runs as an unprivileged user).
- `csfle_interop.py`: the run below. It prints lengths and the key version from the wrapped DEK's `vault:v<N>:`
  header, never tokens, field values or ciphertexts.
- `run.sh`: starts Kafka, runs the client, removes what it started. It works with a remote Docker engine
  (`DOCKER_CONTEXT`); the gateway's CA certificate is streamed into the client container.

## Schema Registry

The rule set (the `ENCRYPT` rule) lives in Schema Registry, and the KEK and the wrapped DEKs in its DEK registry. The
community Schema Registry image (`confluentinc/cp-schema-registry:8.4.1`, with the DEK registry extension) accepts the
schema but drops its rule set ("RuleSets are only supported by Confluent Enterprise and Confluent Cloud"), so the
client would not encrypt. The run therefore uses the client's in-memory registry (`mock://`) for the schema, the KEK
and the DEK; Kafka is real. The writer and the reader each get their own rule executor and DEK registry client. The
reader's registry receives only what a shared DEK registry holds (the KEK's KMS type and key ID, and the wrapped DEK),
so the reader must unwrap the DEK through the gateway, as a consumer in another process would.

What the `mock://` run does not prove: that a real Schema Registry stores the rule set and delivers it to the clients,
and that a DEK registry shared across processes works (here the writer's and the reader's registry clients live in one
process; the reader's copy only imitates what a shared registry would hold). Ceph was not run either, here or in
[`interop/vault-clients`](../vault-clients/README.md).

## What the gateway needs

A Transit mount `transit` with a key `csfle` (`POST transit/keys/csfle`; the client never creates keys), and a token
with `Encrypt` and `Decrypt` on that mount. The KEK's key ID is the key's URL, `https://<host-ip>:8200/transit/keys/csfle`
(the client builds `hcvault://https://<host-ip>:8200/transit/keys/csfle` from it); give the host's LAN address and put
it in the gateway certificate's subject alternative names. The client sends `POST transit/encrypt/csfle` with
`{"plaintext": ..., "context": ""}` and `POST transit/decrypt/csfle` with `{"ciphertext": ..., "context": ""}`.

## Run

```bash
docker build -t kg-csfle-client:2.16.2 interop/confluent-csfle
export KG_VAULT_ADDR=https://<host-ip>:8200 KG_CA_FILE=<ca.pem> VAULT_TOKEN=<token with Encrypt and Decrypt>
interop/confluent-csfle/run.sh up      # Kafka on the network kg-csfle
interop/confluent-csfle/run.sh test
interop/confluent-csfle/run.sh down
docker image rm kg-csfle-client:2.16.2
```

## Results

Against the gateway (real server over HTTPS, in-memory stores), every step passed:

| Step | Result |
|---|---|
| register | Avro schema with an `ENCRYPT` rule on the field tagged `PII`, KEK `kg-csfle-kek`, KMS type `hcvault` |
| produce | the record goes to Kafka; the gateway logs one `transit/encrypt/csfle` (the DEK is wrapped) |
| wrapped DEK | 93 bytes, a `vault:v1:` ciphertext from the gateway |
| consume raw | the field `ssn` is encrypted in the Kafka record (its plaintext is absent); other fields are in clear |
| consume decrypted | the reader unwraps the DEK with `transit/decrypt/csfle` and returns the original field value |

The empty `context` on a non-derived key is ignored, as by Vault. No difference from Vault was found.
