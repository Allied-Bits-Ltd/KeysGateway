# Ceph RGW SSE-KMS end-to-end test (KMIP and Vault KV)

**Status: the suite is written but has not completed a full run. No compatibility claim is made for Ceph.** The runs that
were made stopped when the Docker host and the test machine were too overloaded to finish (each Docker call took 20 to 30
seconds). `last-run.txt` and `calls.txt` do not exist for this suite for that reason; run it again on a quieter machine.

`run-e2e.sh` runs the real `KeysGateway.Server` on this machine and, in Docker, a throwaway single-node Ceph cluster
(one monitor, one memstore OSD, no authentication; `ceph-up.sh` builds it inside `quay.io/ceph/ceph:v19`, Ceph 19.2.7)
with a RADOS Gateway (S3), and an AWS CLI container as the S3 client. It uses the gateway as the key server of S3 SSE-KMS
twice:

1. **KMIP backend** (`rgw_crypt_s3_kms_backend = kmip`): RGW Locates the key by name and Gets it. The key is created and
   activated at the gateway beforehand with PyKMIP (`kmip_create_key.py`, in a container built from
   `Dockerfile.pykmip`), because RGW only reads keys. The RGW client rule has `Read`, `ReadMetadata`, `Locate`.
2. **Vault backend in KV mode** (`rgw_crypt_s3_kms_backend = vault`, token auth, `rgw_crypt_vault_secret_engine = kv`,
   prefix `/v1/kv/data`): RGW reads `kv/data/<key id>`; the secret holds the field `key` with 32 random bytes in base64.

Each pass checks (in `s3-phase.sh` and `raw-check.sh`, one `docker exec` per phase): an unencrypted control object, an
SSE-KMS object (the object reports `aws:kms` and the key id, and reads back unchanged), a 12 MB multipart SSE-KMS
upload that reads back unchanged, that the raw RADOS objects contain no plaintext marker (and that the control object's
do, so the check works), a write with an unknown key id (refused), a RADOS Gateway restart, a gateway outage, and a
wrong credential (an unmapped client certificate, or a wrong token). At the end the gateway log is scanned for the
tokens, the pepper, the development key and the Vault key.

## What was actually observed (partial runs, 2026-12-14)

Only these were seen to work; everything else in the list above is untested:

- the single-node cluster and RADOS Gateway start in the Ceph container (after pre-creating the RADOS Gateway's pools
  and giving the OSD an explicit UUID, both done in `ceph-up.sh`; the monitor also needs `mon_data_avail_crit` lowered
  when the Docker host has little free disk);
- PyKMIP created and activated an AES-256 key at the gateway;
- RGW configured for the KMIP backend wrote an SSE-KMS object with `--server-side-encryption aws:kms --ssekms-key-id
  rgw-bucket-key`, and `head-object` reported `aws:kms` and the key id (one run; the read-back check failed there only
  because that run's check used a tool the AWS CLI image does not have, which is fixed since).

The read-back, the raw-object check, the Vault KV mode, the outage and the wrong-credential steps were not seen to pass or fail.
Nothing was observed that points to a gateway gap, but nothing is claimed either.

## Notes for running it

- The S3 client must use path-style addressing against the RGW: `ceph-up.sh` sets `rgw_dns_name` to the container's name
  (`DNS_NAME`), otherwise RGW takes the host name as a bucket name.
- `rgw_crypt_require_ssl = false` lets the test use plain HTTP between the two containers.
- Ceph's documentation lists the KMIP options `rgw_crypt_kmip_ca_path`, `..._client_cert`, `..._client_key` and
  `..._kms_key_template`; the address option `rgw_crypt_kmip_addr` is in the source but not in that page.
  Whether RGW verifies the gateway's certificate against the CA was not established.
- Requirements and environment variables are as for `interop/mysql`; the Ceph image is `KG_E2E_IMAGE`
  (default `quay.io/ceph/ceph:v19`); `KG_E2E_ONLY=kmip|vault` runs one pass.

```powershell
bash interop/ceph-rgw/run-e2e.sh
```
