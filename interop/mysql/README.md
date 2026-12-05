# Percona Server for MySQL end-to-end test

`run-e2e.sh` runs the real `KeysGateway.Server` on this machine and Percona Server for MySQL 8.4 in Docker, and uses
the gateway as the server's keyring twice: once through `component_keyring_kmip` (KMIP 1.4) and once through
`component_keyring_vault` (Vault KV v2). Each run creates a fresh PKI, token, pepper and development key, and scans the
gateway log for them at the end. Shared helpers are in `../common/e2e-lib.sh`.

## What it checks (104 checks: 50 with the KMIP keyring, 49 with the Vault keyring, 5 shared)

| Area | Checks |
|---|---|
| Start-up | the keyring manifest (`mysqld.my` next to `mysqld`) and the component configuration (in the plugin directory) are installed before the first start; the data directory is initialised with the keyring; `performance_schema.keyring_component_status` reports `Active` |
| Encrypted data | `default_table_encryption=ON` and `ENCRYPTION='Y'` tables; the `mysql` system tablespace encrypted; redo log, undo tablespaces and binary log encryption on; an `ENCRYPTION='N'` control table |
| Master key rotation | `ALTER INSTANCE ROTATE INNODB MASTER KEY` twice and `ALTER INSTANCE ROTATE BINLOG MASTER KEY`; the new keys reach the gateway (KMIP Register, KV write); another rotation after the keyring's connection was idle for 130 seconds |
| Restart | mysqld restarts and reads the keys back; data readable; the plaintext marker is absent from the encrypted tablespace files, redo log, binary logs and undo tablespaces, and present in the unencrypted control table (so the file check works) |
| Gateway restart | keys persist in the SQLite metadata and material stores; mysqld restarts against the restarted gateway |
| Gateway outage | with the gateway stopped, mysqld does not start (it cannot open the encrypted system tablespace); it starts once the gateway is back, and the data is intact |
| Wrong credential | KMIP: a valid but unmapped client certificate (Permission Denied) and a certificate from an untrusted CA (refused at the TLS handshake); Vault: a wrong token (403); both: a gateway certificate not issued by the configured server CA (`server_ca`, with peer and host name verification on; `vault_ca`). mysqld does not start in each case, and starts again with the right settings |
| Hygiene | no token, pepper or development key in the gateway log; a material backup was written |

## Gateway configuration the keyrings need

- **KMIP client rule:** `Permissions: [ "DatabaseClient", "Lifecycle", "Destroy" ]` and `AllowDestroy: true` on the
  namespace. The keyring activates every key it registers (Activate needs `Lifecycle`). Binary log master key rotation
  removes keys (Revoke, then Destroy) and registers a key under a removed name again; the gateway frees a name only
  when its object is destroyed.
- **`Kmip:IdleTimeoutSeconds: 0`** (or a value longer than any pause in key operations). The keyring keeps one KMIP
  connection open and does not reconnect before a request, so its first request after the gateway closed an idle
  connection fails. With the default of 120 seconds, a rotation after a longer pause fails with "Can't find master key
  from keyring"; the next attempt reconnects.
- **Vault token:** `Permissions: [ "DatabaseClient", "Lifecycle" ]`. The keyring removes keys with a soft delete.
- **Vault mount:** `WritePolicy: Versioned`. The keyring writes paths again after deleting them (its start-up probe key
  and the binary log key markers), which a `WriteOnce` mount refuses.

Observed without those settings (earlier runs, kept here as findings):
- without `Destroy`, `ALTER INSTANCE ROTATE BINLOG MASTER KEY` failed ("The name is already in use"), and the half-done
  rotation left mysqld unable to start ("Unable to recover binary log master key");
- with the 120-second idle timeout, rotations after a pause failed as described above.

## Requirements

- bash (Git Bash on Windows), openssl, curl;
- a built `KeysGateway.Server` (`dotnet build`); the test runs it as `dotnet KeysGateway.Server.dll` and stops it by
  process id, on ports 25696 (KMIP) and 28200 (Vault) by default;
- a Docker CLI whose context runs Linux containers that can reach this machine on those ports (a local engine or a
  remote one); the script finds the CLI at `%LOCALAPPDATA%/Programs/docker-cli/docker.exe` if `docker` is not on the
  PATH.

## Run

```powershell
bash interop/mysql/run-e2e.sh
```

Environment: `KG_E2E_HOST_IP` (this machine's IP as seen from containers; detected otherwise), `KG_E2E_IMAGE` (default
`percona/percona-server:8.4.11-12`), `KG_E2E_DOCKER`, `KG_E2E_KMIP_PORT`, `KG_E2E_VAULT_PORT`, `KG_E2E_ONLY` (`kmip`
or `vault`), `KG_E2E_KEEP=1` (keep the work directory and containers). The result list is written to `last-run.txt`;
the exit code is 0 only if every check passed. A full run takes about 30 minutes.

The gateway runs in Development mode with the opt-in SQLite material store and the development key protector, so no
cloud account is needed.

## Client behaviour worth knowing

- With the Vault keyring, mysqld 8.4.11 aborts with a C++ assertion (`unique_ptr ... operator*`) instead of a clean
  error when the keyring cannot initialise (gateway down, wrong token). The outcome is the same: mysqld does not start.
  Percona tracks a crash after a Vault initialisation failure as PS-11531.
- The KMIP keyring's `tls_peer_verification` and `tls_hostname_verification` are false by default. The test turns both
  on, and checks that a gateway certificate from another CA is then refused.

## Not covered

Percona Server for MySQL 8.0 (its Vault keyring is the older plugin) and 9.x; `object_group`; replication;
`keyring_udf` functions; the cloud backends.
