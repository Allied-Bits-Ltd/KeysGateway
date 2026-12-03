# pg_tde end-to-end test

`run-e2e.sh` runs the real `KeysGateway.Server` on this machine and Percona Distribution for PostgreSQL 18 with pg_tde in
Docker, then drives pg_tde through the gateway's KMIP and Vault v2 endpoints, from a primary and from a streaming standby. Each run creates a fresh PKI, token,
pepper and development key, and scans the gateway log for them at the end.

## What it checks (73 checks)

| Area | Checks |
|---|---|
| KMIP provider (database scope) | provider added over mutual TLS; principal key created (KMIP Register) and set (Locate + Get); `tde_heap` table encrypted and readable; duplicate key name refused |
| Vault v2 provider (database scope) | provider validated (`sys/mounts` + metadata list); key created (KV write) and set (KV read); encrypted table readable |
| Server key and WAL encryption | global KMIP provider; server key created and set; `pg_tde.wal_encrypt = on`; PostgreSQL restart fetches the server key at start-up; all data readable |
| Rotation | new principal keys over KMIP and Vault; data readable after rotation and restart |
| Standby and `pg_tde_basebackup` | `pg_tde_basebackup -E` (encrypted WAL streaming) builds a hot standby; the standby has its own certificate (CN `pg-tde-2`) and Vault token at the paths the replicated provider configuration names, so the gateway serves a second, separately mapped host; streaming, encrypted tables readable on the standby, new rows replicated, KMIP and Vault principal key rotation replayed on the standby, standby restart; the gateway log shows the standby's own identities |
| Gateway restart | keys persist in the SQLite metadata and material stores; PostgreSQL restarts against the restarted gateway |
| Gateway outage | with the gateway stopped, PostgreSQL refuses to start ("key not found"); after the gateway returns it starts and the data is intact |
| Authentication | wrong Vault token refused (list 403); untrusted client certificate refused at the TLS handshake; valid but unmapped certificate gets KMIP Permission Denied |
| Hygiene | no token, pepper or development key in the gateway log; a material backup was written |

## Requirements

- bash (Git Bash on Windows), openssl, curl;
- a built `KeysGateway.Server` (`dotnet build`);
- a Docker CLI whose context runs Linux containers that can reach this machine on TCP 5696 and 8200 (a local engine
  or a remote one); the script finds the CLI at `%LOCALAPPDATA%/Programs/docker-cli/docker.exe` if `docker` is not on
  the PATH.

## Run

```powershell
bash interop/pgtde/run-e2e.sh
```

Environment: `KG_E2E_HOST_IP` (this machine's IP as seen from containers; detected otherwise), `KG_E2E_IMAGE`
(default `percona/percona-distribution-postgresql:18.7`, pg_tde 2.2.2; `kg-pgtde:18.7-pgtde2.3.0` for 2.3.0, see below), `KG_E2E_DOCKER`, `KG_E2E_KEEP=1` (keep work directory and
containers). The result list is written to `interop/pgtde/last-run.txt`; the exit code is 0 only if every check passed.

By default the gateway runs in Development mode with the opt-in SQLite material store and the development key
protector, so no cloud account is needed.

With `KG_E2E_BACKEND=aws` the gateway uses the Secrets Manager material store and the KMS key protector instead (every
check runs except the SQLite backup check). Set `KG_E2E_AWS_REGION`, `KG_E2E_AWS_KMS_KEY_ID` (a symmetric test key) and
`KG_E2E_AWS_PREFIX` (the name prefix of the secrets the run creates), and give the gateway credentials through the AWS
SDK default chain, for example `AWS_*` environment variables for a role with the permissions listed in the deployment
guide. The run leaves its secrets in place; force-delete everything under the prefix afterwards.

With `KG_E2E_BACKEND=azure` the gateway uses the Key Vault secrets material store and the Key Vault key protector, and
signs in as a service principal with a certificate (`ClientCertificate`, the kind meant for production outside Azure).
Set `KG_E2E_AZURE_VAULT_URI` (the secrets vault), `KG_E2E_AZURE_PREFIX` (letters and digits), `KG_E2E_AZURE_KEY_ID`
(the versionless identifier of an RSA key in a vault with purge protection), `KG_E2E_AZURE_TENANT_ID`,
`KG_E2E_AZURE_CLIENT_ID` and `KG_E2E_AZURE_CERTIFICATE` (PEM with the private key). The log check also looks for the
private key. The run leaves its secrets in place; delete and purge everything under the prefix afterwards.

## pg_tde 2.3.0

Percona publishes no pg_tde 2.3.0 package or image yet (checked 2026-11-30; the newest RPM is 2.2.2), so
`pg_tde-2.3.0/build-image.sh` builds a test image: the unchanged `percona/percona-distribution-postgresql:18.7` image
plus pg_tde 2.3.0 compiled from the tagged source (commit `5dd7a9e`, libkmip at its pinned commit). The Docker context is
made with `git archive` from a local clone of the public pg_tde repository at tag 2.3.0 (`KG_PGTDE_SRC`), so no pg_tde
code is copied into this repository.

```powershell
bash interop/pgtde/pg_tde-2.3.0/build-image.sh
$env:KG_E2E_IMAGE = "kg-pgtde:18.7-pgtde2.3.0"; bash interop/pgtde/run-e2e.sh
```

Build notes (all in the builder stage only):
- **Headers:** Percona's repository has no devel packages for the image's exact rebuilds (server 18.7.1-4.2, libcurl
  8.23.0-3.4), so the signature-checked neighbouring rebuilds of the same upstream versions (18.7.1-4.1, 8.23.0-3.8) are
  unpacked without the release-match check. `libpgfeutils.a` comes from `percona-postgresql18-static`.
- **libcurl.pc** lists static-link-only dependencies whose `.pc` files are not installed; that line is dropped, since
  pg_tde links libcurl dynamically.
- **LTO:** Percona's static libraries carry GCC 14 LTO bytecode beside machine code; the image has GCC 11, so the tools
  are linked with LTO off.

## Not covered yet

The Azure backend (needs a test subscription), and pg_tde 2.3.0 from an official Percona build.
