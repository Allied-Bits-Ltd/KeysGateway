# MariaDB `hashicorp_key_management` end-to-end test

`run-e2e.sh` runs the real `KeysGateway.Server` on this machine and MariaDB 11.8 in Docker, and uses the gateway as the
Vault KV v2 server of MariaDB's `hashicorp_key_management` encryption plugin. MariaDB has no KMIP plugin, so this is the
only way to use the gateway for MariaDB data-at-rest encryption. Each run creates a fresh PKI, tokens, pepper and
development key, and scans the gateway log for them (and for both versions of the data encryption keys) at the end.
Shared helpers are in `../common/e2e-lib.sh`.

The official `mariadb` image does not contain the plugin. The `Dockerfile` adds the vendor package
`mariadb-plugin-hashicorp-key-management` (about 19 KB, same version as the server) from the MariaDB package repository that
the image is already configured with. The script builds the image (`kg-mariadb:11.8-hkm`) on first use.

## What it checks (55 checks)

| Area | Checks |
|---|---|
| Start-up | the data directory is initialised and the server starts with the plugin; `hashicorp_key_management` is `ACTIVE`; two data encryption keys (ids 1 and 2) were written to the gateway the way an administrator does (`vault kv put`: a secret `<mount>/data/<id>` with the field `data` holding 64 hex characters) |
| Encrypted data | `innodb_encrypt_tables=ON` tables use key 1; a table with `ENCRYPTION_KEY_ID=2` uses key 2; an `ENCRYPTED=NO` control table; an Aria table; redo log and binary log encryption on |
| Key rotation | a new KV version of keys 1 and 2 is written; the background encryption threads rotate the tablespaces to key version 2 (`information_schema.innodb_tablespaces_encryption`); data stays readable; new rows can be written |
| Restart | mariadbd restarts and reads old and new key versions back; the plaintext marker is absent from the encrypted `.ibd` files, the Aria files, the redo log and the binary logs (written with key versions 1 and 2), and present in the unencrypted control table (so the file check works) |
| Gateway restart | keys persist in the stores; mariadbd restarts against the restarted gateway |
| Gateway outage | with the gateway stopped, mariadbd does not start (`InnoDB: cannot enable encryption, encryption plugin is not available`); it starts once the gateway is back, data intact |
| Wrong credential | a wrong token and a gateway certificate not issued by the configured `vault_ca`: mariadbd does not start; with the right settings it starts again |
| Hygiene | no token, pepper, development key or data encryption key (either version) in the gateway log, which was written at Trace level |

## Gateway configuration the plugin needs

- **Vault mount:** `WritePolicy: Versioned`. A rotation is a new KV version of the same path (`vault kv put` again); a
  `WriteOnce` mount would refuse it.
- **The plugin's token needs only read access:** `Permissions: [ "Read", "ReadMetadata", "Locate" ]`. The test uses a
  second token with `DatabaseClient` to write the keys, as an administrator would.
- **Plugin settings** (`/etc/mysql/conf.d/kg.cnf`): `hashicorp_key_management_vault_url = https://<gateway>:8200/v1/<mount>`
  (the mount is part of the URL), `..._token`, `..._vault_ca`. The test lowers `..._cache_version_timeout` to 1000 ms
  (default 60000 ms) so that a new key version is noticed quickly.
- `calls.txt` is the list of Vault calls the plugin made: `GET <mount>/data/<id>` (for each key and key version it needs)
  and `GET sys/mounts/<mount>/tune` (the KV version check at start-up). All were answered 200; the plugin made no call the
  gateway lacks.

## Requirements

- bash (Git Bash on Windows), openssl, curl;
- a built `KeysGateway.Server` (`dotnet build`); the test runs it as `dotnet KeysGateway.Server.dll` on port 28200 by
  default (`KG_E2E_VAULT_PORT`);
- a Docker CLI whose context runs Linux containers that can reach this machine on that port.

## Run

```powershell
bash interop/mariadb/run-e2e.sh
```

Environment: `KG_E2E_HOST_IP`, `KG_E2E_IMAGE` (default `kg-mariadb:11.8-hkm`), `KG_E2E_DOCKER`, `KG_E2E_KEEP=1`. The result
list is written to `last-run.txt` and the plugin's calls to `calls.txt`; the exit code is 0 only if every check passed. A
run takes about 25 minutes (most of it is waiting for restarts). The gateway runs in Development mode with the SQLite
material store and the development key protector.
