# Percona Server for MongoDB end-to-end test

`run-e2e.sh` runs the real `KeysGateway.Server` on this machine and Percona Server for MongoDB 8.0 in Docker, and uses
the gateway as the master key store of WiredTiger encryption at rest twice: once as the KMIP server (KMIP 1.0) and once
as the Vault server (KV v2). Each run creates a fresh PKI, token, pepper and development key, and scans the gateway log
for them at the end. Shared helpers are in `../common/e2e-lib.sh`.

## What it checks (62 checks: 29 over KMIP, 28 over Vault, 5 shared)

| Area | Checks |
|---|---|
| Start-up | mongod starts with `--enableEncryption` and the key server; it creates the master key at the gateway (KMIP Register and Activate; KV config and metadata read, then KV write) |
| Encrypted collections | documents written to two collections and read back |
| Master key rotation | mongod stopped and started once with `--kmipRotateMasterKey` or `--vaultRotateMasterKey`, which re-encrypts the key database and exits; the new key reached the gateway (a second KMIP Register; KV secret version 2); mongod starts with the rotated key and the data is readable |
| Restart | data readable; the plaintext marker is absent from every file under the data directory, journal included (block and journal compression are off, so the check would see plaintext) |
| Gateway restart | keys persist in the SQLite metadata and material stores; mongod restarts against the restarted gateway |
| Gateway outage | with the gateway stopped, mongod does not start; it starts once the gateway is back, and the data is intact |
| Wrong credential | KMIP: a valid but unmapped client certificate (Permission Denied) and a certificate from an untrusted CA (refused at the TLS handshake); Vault: a wrong token (403); both: a gateway certificate not issued by the configured server CA. mongod does not start in each case, and starts again with the right settings |
| Hygiene | no token, pepper or development key in the gateway log; a material backup was written |

The certificates and token are put into a Docker volume owned by mongod's user (mode 0600), shared by the containers
of a pass, together with the data volume, so that the one-off rotation run sees the same files.

## Gateway configuration

- **KMIP client rule:** `Permissions: [ "DatabaseClient", "Lifecycle" ]`. mongod activates the key it registers, and
  polls its State attribute.
- **Vault mount:** `WritePolicy: Versioned`. Rotation writes a new version of the same secret.
- MongoDB's KMIP keys have no name; keep MongoDB in a namespace of its own.

## Requirements

- bash (Git Bash on Windows), openssl, curl;
- a built `KeysGateway.Server` (`dotnet build`); the test runs it as `dotnet KeysGateway.Server.dll` and stops it by
  process id, on ports 25696 (KMIP) and 28200 (Vault) by default;
- a Docker CLI whose context runs Linux containers that can reach this machine on those ports (a local engine or a
  remote one); the script finds the CLI at `%LOCALAPPDATA%/Programs/docker-cli/docker.exe` if `docker` is not on the
  PATH.

## Run

```powershell
bash interop/mongodb/run-e2e.sh
```

Environment: `KG_E2E_HOST_IP` (this machine's IP as seen from containers; detected otherwise), `KG_E2E_IMAGE` (default
`percona/percona-server-mongodb:8.0.38-16`), `KG_E2E_DOCKER`, `KG_E2E_KMIP_PORT`, `KG_E2E_VAULT_PORT`, `KG_E2E_ONLY`
(`kmip` or `vault`), `KG_E2E_KEEP=1` (keep the work directory, containers and volumes). The result list is written to
`last-run.txt`; the exit code is 0 only if every check passed. A full run takes about 50 minutes, most of it waiting
for mongod to give up in the refusal checks.

The gateway runs in Development mode with the opt-in SQLite material store and the development key protector, so no
cloud account is needed.

## Not covered

Percona Server for MongoDB 6.0, 7.0 and 8.3; MongoDB Enterprise; replica sets; `kmipKeyIdentifier` and
`vaultSecretVersion`; revoking the key while mongod runs (`keyStatePollingSeconds`); the `max_versions` limit for
Vault rotation; the cloud backends.
