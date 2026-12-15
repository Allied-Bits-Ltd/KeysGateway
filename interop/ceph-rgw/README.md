# Ceph RGW SSE-KMS end-to-end test (KMIP and Vault KV)

`run-e2e.sh` runs the real `KeysGateway.Server` on this machine and, in Docker, a throwaway single-node Ceph cluster
(one monitor, one memstore OSD, no authentication; `ceph-up.sh` builds it inside `quay.io/ceph/ceph:v19`, Ceph 19.2.7)
with a RADOS Gateway (S3), and an AWS CLI container as the S3 client. It uses the gateway as the key server of S3
server-side encryption with KMS keys (SSE-KMS) twice. Each run creates a fresh PKI, tokens, pepper and development key,
and scans the gateway log for them (and for the Vault key) at the end. Shared helpers are in `../common/e2e-lib.sh`.

1. **KMIP backend** (`rgw_crypt_s3_kms_backend = kmip`): RGW Locates the key by name and Gets it. The key is created and
   activated at the gateway beforehand with PyKMIP (`kmip_create_key.py`, run in a container built from
   `Dockerfile.pykmip`), because RGW only reads keys. The RGW client rule has `Read`, `ReadMetadata` and `Locate`.
2. **Vault backend in KV mode** (`rgw_crypt_s3_kms_backend = vault`, token auth, `rgw_crypt_vault_secret_engine = kv`,
   prefix `/v1/kv/data`): RGW reads `kv/data/<key id>`; the secret holds the field `key` with 32 random bytes in base64.
   The token has `Read`, `ReadMetadata` and `Locate`.

## What it checks (72 checks: 29 for each backend, 14 shared)

| Area | Checks |
|---|---|
| Write and read | an unencrypted control object; an SSE-KMS object (the object reports `aws:kms` and the key id, and reads back unchanged); a 12 MB multipart SSE-KMS upload that reads back unchanged |
| Raw data | no plaintext marker in the raw RADOS objects of the SSE-KMS and multipart objects; the marker is present in the control object's raw objects (so the check works) |
| Unknown key | a write with a key id the gateway does not have is refused (`NoSuchKey`) |
| RGW restart | both objects still read back |
| Gateway outage | with the gateway stopped, the SSE-KMS object cannot be read (RGW waits for the connection, and the S3 client times out; the unencrypted object stays readable); with the gateway back it reads again |
| Wrong credential | KMIP: a valid client certificate that no rule maps; Vault: a wrong token. The SSE-KMS object cannot be read (`InvalidArgument` or `AccessDenied` from RGW, with "Failed to retrieve the actual key"); with the right credential it reads again |
| Hygiene | no token, pepper, development key or Vault key in the gateway log |

`calls.txt` lists what RGW asked the gateway: KMIP `Locate` and `Get` (both succeeded every time; RGW sent no other
operation) and, in Vault mode, `GET kv/data/<key id>` only. Nothing was refused or unsupported.

## Settings that mattered

- RGW needs path-style requests from the S3 client: `ceph-up.sh` sets `rgw_dns_name` to the container's name, otherwise RGW
  reads the host name as a bucket.
- `rgw_crypt_require_ssl = false` lets the test use plain HTTP between the two containers. Real deployments keep the
  default (SSE needs HTTPS).
- RGW refuses a Vault token file that other users can read ("permissions are too open"); `docker cp` leaves it
  world-readable, so the test runs `chmod 600` on it.
- KMIP: the key name RGW looks for is `rgw_crypt_kmip_kms_key_template` with `$keyid` replaced; the test uses
  `kg-$keyid`. Ceph's documentation of the KMIP options omits `rgw_crypt_kmip_addr`, which is in the source.
- Vault: `rgw_crypt_vault_prefix` is `/v1/<mount>/data`, and the key id (`ceph/bucketkey` here) is the rest of the KV path.
- Ceph itself needed, for a single throwaway node: the RGW pools created first, an explicit OSD uuid, and a low
  `mon_data_avail_crit` when the Docker host has little free disk (all in `ceph-up.sh`).
- Whether RGW verifies the gateway's certificate against `rgw_crypt_kmip_ca_path` was not tested (the "wrong CA" case is not
  part of this suite).

## Requirements and run

- bash (Git Bash on Windows), openssl, curl; a built `KeysGateway.Server`; a Docker CLI whose context runs Linux
  containers that can reach this machine on the KMIP (25696) and Vault (28200) ports.
- Images: `quay.io/ceph/ceph:v19` (about 1.2 GB), `amazon/aws-cli`, and a PyKMIP image built from `Dockerfile.pykmip`.

```powershell
bash interop/ceph-rgw/run-e2e.sh
```

Environment: `KG_E2E_HOST_IP`, `KG_E2E_IMAGE` (Ceph image), `KG_E2E_S3_IMAGE`, `KG_E2E_PYKMIP_IMAGE`, `KG_E2E_DOCKER`,
`KG_E2E_KEEP=1`, `KG_E2E_ONLY=kmip|vault`. The result list is written to `last-run.txt` and the calls to `calls.txt`; the
exit code is 0 only if every check passed. A run takes about 15 minutes on a quiet machine.
