# MinIO KES with the Vault keystore: blocked, with evidence

**Result: KES cannot use KeysGateway as its keystore.** `run-e2e.sh` reproduces the blocker with the real KES image
(`quay.io/minio/kes:latest`) and records it. Its PASS lines mean "the blocker was reproduced as described", not that KES
works.

## What was checked

- **Authentication.** KES authenticates to Vault with **AppRole** or **Kubernetes** only. Its keystore configuration
  has no static-token option: a configuration with `keystore.vault.token` is refused by KES itself with
  `invalid vault keystore: no authentication method specified`. KeysGateway has static tokens only (no AppRole, no
  Kubernetes auth), so there is nothing to configure.
- **With AppRole credentials**, KES starts, calls `PUT /v1/auth/approle/login` and stops on the gateway's answer
  (403 `permission denied`; the gateway does not implement the method and does not fake a login). The call is in
  `calls.txt`.
- KES uses the **KV engine version** given in its configuration (`version: v1` or `v2`). The run used `v2`. Which KV calls it
  makes after logging in could not be observed, because the login fails first.

## Gap

This is the AppRole gap (gap 3.3 in the client-ecosystem research note): issuing tokens through `auth/approle/login`
needs a small issued-token subsystem (token store, TTL and expiry). No workaround was added to the gateway.

The KES open-source repository is archived and no longer maintained (last release 2025-03-12); MinIO now ships a
commercial key manager. Even with AppRole, the value of this target is therefore limited.

## Run

```powershell
bash interop/minio-kes/run-e2e.sh
```

Requirements and environment variables are the same as in `interop/mysql`; the image is pulled from quay.io
(`KG_E2E_IMAGE` overrides it). Result: `last-run.txt`, calls: `calls.txt`.
