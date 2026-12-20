# Connecting clients

KeysGateway speaks two protocols:

| Protocol | Default endpoint | Client authentication | Typical client |
|---|---|---|---|
| KMIP 1.0–1.4 and 2.0 (TTLV over TLS) | TCP 5696 | TLS client certificate, matched by a client rule; optional username and password as a second factor | pg_tde KMIP provider, MySQL and MongoDB keyrings, PyKMIP, SecureBlackbox |
| Vault-compatible API (KV v2 and Transit) | `https://0.0.0.0:8200` | Vault token (`X-Vault-Token` or `Authorization: Bearer`) | pg_tde Vault v2 provider, MySQL and MongoDB keyrings, `vault` and `bao` CLIs, hvac, VaultSharp, Spring Vault, a Kubernetes KMS plugin, Confluent field encryption |

Each client identity (client rule or token) belongs to exactly one namespace. A client sees only the keys and secrets of
its namespace. See [concepts.md](concepts.md) for namespaces and [configuration.md](configuration.md) for every setting.

## What has been tested

| Client | Version | Protocol | Result |
|---|---|---|---|
| Percona pg_tde (official image `percona-distribution-postgresql:18.7`) | 2.2.2 | KMIP 1.4 and Vault v2 | 73 of 73 end-to-end checks (`interop/pgtde/run-e2e.sh`) |
| Percona pg_tde (image built from the tagged source) | 2.3.0 | KMIP 1.4 and Vault v2 | 73 of 73 checks |
| Percona Server for MySQL (official image `percona-server:8.4.11-12`) | 8.4.11 | KMIP 1.4 (`component_keyring_kmip`) and Vault KV v2 (`component_keyring_vault`) | 104 of 104 end-to-end checks (`interop/mysql/run-e2e.sh`) |
| Percona Server for MongoDB (official image `percona-server-mongodb:8.0.38-16`) | 8.0.38 | KMIP 1.0 and Vault KV v2 | 62 of 62 end-to-end checks (`interop/mongodb/run-e2e.sh`) |
| MariaDB `hashicorp_key_management` plugin (official image `mariadb:11.8` plus the plugin package) | 11.8.10 | Vault KV v2 | 55 of 55 end-to-end checks (`interop/mariadb/run-e2e.sh`) |
| Ceph RADOS Gateway SSE-KMS (image `quay.io/ceph/ceph:v19`) | 19.2.7 | KMIP (Locate and Get) and Vault KV v2 | 72 of 72 end-to-end checks, both backends (`interop/ceph-rgw/run-e2e.sh`) |
| Terraform Vault provider (Terraform 1.13 image; the provider version is not pinned and was the newest at the time) | 1.13 | Vault KV v2, static token with `skip_child_token = true` | 20 of 20 checks |
| consul-template (`hashicorp/consul-template:0.41`) | 0.41 | Vault KV v2, static token | 20 of 20 checks |
| Ansible `community.hashi_vault` (lookups and modules) | 7.1.0 | Vault KV v2, static token | 13 of 13 checks |
| Argo CD Vault Plugin (command line, not Argo CD) | 1.18.1 | Vault KV v2, static token | 17 of 17 checks |
| PyKMIP | 0.11.0 | KMIP 1.4 and 2.0 | 19 of 19 steps in each version |
| SecureBlackbox `TElKMIPClient` | — | KMIP 1.2, 1.3, 1.4 | 16 of 16 steps; also with a header credential on 1.4 |
| HashiCorp `vault` CLI | 2.2.2 | Vault KV v2 | 21 of 21 steps |
| OpenBao `bao` CLI | 2.7.3 | Vault KV v2 | 21 of 21 steps |
| hvac (Python) | 2.4.0 | Vault KV v2 | 21 of 21 steps |
| VaultSharp (.NET) | 1.17.5.1 | Vault KV v2 | 21 of 21 steps |
| HashiCorp `vault` CLI | 2.2.2 | Vault Transit | 19 of 19 steps |
| OpenBao `bao` CLI | 2.7.3 | Vault Transit | 19 of 19 steps |
| hvac (Python) | 2.4.0 | Vault Transit | 24 of 24 steps |
| VaultSharp (.NET) | 1.17.5.1 | Vault Transit | 19 of 19 steps |
| Spring Vault (Java, `VaultTransitTemplate`) | 4.1.2 | Vault Transit | 17 of 17 steps |
| vault-kubernetes-kms plugin (tag `v1.4.0`, commit `a4ce7ca04aa211fefa6610dd2d695b89f9c65a32`) with Kubernetes KMS v2, in kind 0.33.0 (Kubernetes 1.37.0) | v1.4.0 | Vault Transit | every step passed: Secrets encrypted in etcd, key rotation, rewrite of all Secrets (`interop/kubernetes-kms`) |
| Confluent client-side field encryption (Python client `confluent-kafka` with the `ENCRYPT` rule and the Vault KMS driver) | 2.16.2 | Vault Transit | every step passed, with a real Kafka 4.4.0; its Schema Registry was the client's in-memory one (`mock://`), not a Schema Registry server (`interop/confluent-csfle`) |

All of these runs used the SQLite stores and the development key protector, except that the Kubernetes KMS and Confluent runs
used in-memory stores. Every Transit client except the last two also passes the same scenario against HashiCorp Vault 2.2.2 and OpenBao
2.7.3 dev servers, and the Transit engine was compared with both request by request (see
[Transit: deliberate differences from Vault](limitations.md#transit-deliberate-differences-from-vault)). In addition, pg_tde 2.2.2 has been run end
to end against gateways that use the live cloud services: with the AWS backend (KMS and Secrets Manager) and with the
Azure backend (Key Vault keys and secrets), 72 of 72 checks each (all except the SQLite backup check). The MySQL,
MongoDB and other client runs have not been repeated against the cloud backends. See
[Live cloud services](limitations.md#live-cloud-services).

## Preparing client identities

### KMIP: certificates and client rules

KMIP clients must present a TLS client certificate. The gateway accepts it when:

1. the chain builds to one of the CAs in `Kmip:TrustedClientCaPaths` (the operating system's trust store is not used,
   and certificates are not downloaded unless `Kmip:RevocationMode` is `Online`);
2. the certificate is valid now, and if it has an extended key usage extension, that includes client authentication;
3. a client rule in `Kmip:ClientRules` matches it.

A certificate that fails step 1 or 2 is refused during the TLS handshake. A certificate that passes the handshake but
matches no rule gets one Permission Denied response, and then the connection is closed.

A rule matches when every criterion it sets matches. The first matching rule wins.

| Criterion | Compared with |
|---|---|
| `SubjectCommonName` | the subject CN attribute only (exact, case-sensitive) |
| `SanDns` | a DNS subject alternative name (case-insensitive) |
| `SanUri` | a URI subject alternative name (exact) |
| `SanEmail` | an e-mail subject alternative name (case-insensitive) |
| `Issuer` | the issuer distinguished name (exact) |
| `CertificateSha256` | the SHA-256 fingerprint of the certificate |
| `SpkiSha256` | the SHA-256 hash of the certificate's public key info |

A rule needs at least one criterion, and no criterion may be blank. `Permissions` defaults to `DatabaseClient`
(`Read`, `ReadMetadata`, `Locate`, `Create`), which is all pg_tde needs.

| Permission | KMIP operations | Vault requests |
|---|---|---|
| `Read` | Get | read a secret version |
| `ReadMetadata` | Get Attributes, Get Attribute List | read secret metadata and `<mount>/config` |
| `Locate` | Locate | LIST |
| `Create` | Register, Create | write a secret version |
| `ModifyAttributes` | Add, Modify, Delete and Set Attribute | write secret metadata |
| `Lifecycle` | Activate, Revoke; changing the Activation or Deactivation Date (with `ModifyAttributes`) | soft delete, undelete |
| `Destroy` | Destroy (also needs `AllowDestroy` on the namespace) | destroy versions, delete metadata (also needs `AllowDestroy`) |

Example rule for one PostgreSQL host:

```json
"Kmip": {
  "CertificatePath": "<path-to-server-certificate.pem>",
  "CertificateKeyPath": "<path-to-server-key.pem>",
  "TrustedClientCaPaths": [ "<path-to-client-ca.pem>" ],
  "ClientRules": [
    { "Name": "pg-host-1", "Namespace": "pg-a", "SubjectCommonName": "<client-certificate-cn>" }
  ]
}
```

Put the host name or IP address that clients connect to into the server certificate's subject alternative names.
Client rules, client CAs and the server certificate are reloaded without a restart (see
[operations.md](operations.md#configuration-reload)).

### Vault: tokens and mounts

Tokens are random strings of the form `kgt.` plus 43 characters. The gateway stores only an HMAC-SHA-256 hash of each
token, keyed with the token pepper (by default the environment variable `KEYSGATEWAY_TOKEN_PEPPER`).

1. Create the pepper once: `KeysGateway.Server pepper create`. Store it in the environment of the gateway and of the
   `admin` commands.
2. Create a token: `KeysGateway.Server token create`. It prints the token once and its hash.
3. Put the hash into `Vault:Tokens`, and give the token to the client.

See [cli.md](cli.md) for the exact output.

```json
"Vault": {
  "Url": "https://0.0.0.0:8200",
  "CertificatePath": "<path-to-server-certificate.pem>",
  "CertificateKeyPath": "<path-to-server-key.pem>",
  "Mounts": [ { "Path": "tde", "Namespace": "pg-a", "WritePolicy": "WriteOnce" } ],
  "Tokens": [
    { "Name": "pg-host-1", "Namespace": "pg-a", "TokenHash": "<64-hex-characters-from-token-create>", "Mounts": [ "tde" ] }
  ]
}
```

- A mount is a KV v2 engine (the default) or a Transit engine (`"Type": "Transit"`, see
  [Transit](#transit-encryption-as-a-service)) at a path. `WriteOnce` (the default) refuses a second write to a path whose latest version
  exists and is not destroyed, also after a soft delete. Use it for database keys, which must never change. `Versioned`
  gives standard Vault semantics.
- A token may use only the mounts listed in its `Mounts`. An empty list means every KV mount of its namespace, but no
  Transit mount: a Transit mount must be named. List the mounts in every token.
- Paths resolve to the mount with the longest matching prefix. A pg_tde mount path such as `tde/data/global-key`
  therefore works with a mount named `tde`.
- `X-Vault-Namespace` is supported: its value is put in front of the request path before the mount is looked up, and
  only the token's own mounts are searched. A mount at `<vault-namespace>/tde` serves a client that sends that
  namespace and uses the mount path `tde`.
- Tokens are reloaded without a restart. Mounts need a restart.

## pg_tde with the KMIP provider

pg_tde needs a client certificate and key, and the CA that issued the gateway's server certificate, as files readable
by the `postgres` user. The SQL below is the sequence the end-to-end test runs; replace the placeholders.

PostgreSQL must load the library: `shared_preload_libraries = 'pg_tde'`.

### Database key provider

```sql
CREATE EXTENSION pg_tde;

SELECT pg_tde_add_database_key_provider_kmip(
  'kmip', '<gateway-host>', 5696,
  '/etc/pg_tde/client.pem', '/etc/pg_tde/client.key', '/etc/pg_tde/ca.pem');

-- KMIP Register
SELECT pg_tde_create_key_using_database_key_provider('<key-name>', 'kmip');
-- KMIP Locate, then Get
SELECT pg_tde_set_key_using_database_key_provider('<key-name>', 'kmip');

CREATE TABLE <table> (id int PRIMARY KEY, v text) USING tde_heap;
SELECT pg_tde_is_encrypted('<table>');
```

Creating a key whose name already exists in the namespace fails: the gateway refuses the duplicate name.

### Global key provider, server key and WAL encryption

```sql
CREATE EXTENSION IF NOT EXISTS pg_tde;
SELECT pg_tde_add_global_key_provider_kmip(
  'kmip-global', '<gateway-host>', 5696,
  '/etc/pg_tde/client.pem', '/etc/pg_tde/client.key', '/etc/pg_tde/ca.pem');
SELECT pg_tde_create_key_using_global_key_provider('<server-key-name>', 'kmip-global');
SELECT pg_tde_set_server_key_using_global_key_provider('<server-key-name>', 'kmip-global');
ALTER SYSTEM SET pg_tde.wal_encrypt = on;
```

Restart PostgreSQL. It fetches the server key from the gateway at start-up, so the gateway must be reachable whenever
PostgreSQL starts. With the gateway down, PostgreSQL does not start; it starts normally once the gateway is back.

### Key rotation

Rotation is done by pg_tde: create a key with a new name and make it the current key.

```sql
SELECT pg_tde_create_key_using_database_key_provider('<new-key-name>', 'kmip');
SELECT pg_tde_set_key_using_database_key_provider('<new-key-name>', 'kmip');
```

The gateway keeps the old key. Nothing on the gateway side needs to change. See
[operations.md](operations.md#key-rotation-from-the-client-side).

### Standby with pg_tde_basebackup

A standby fetches keys itself, through the provider configuration it replicates from the primary. That configuration
names file paths, so the standby needs files at the same paths. They can, and should, hold the standby's own identity:
its own client certificate (matched by its own client rule) and its own Vault token. The tested sequence:

1. Add a client rule for the standby in the same namespace, for example `SubjectCommonName` `pg-host-2`, and a Vault
   token for it.
2. On the standby host, place its certificate, key, the CA and its token file at the paths the primary's providers use.
3. Copy the primary's `pg_tde` directory into the standby's empty data directory.
4. Run `pg_tde_basebackup` with WAL streaming and encryption:

   ```sh
   pg_tde_basebackup -h <primary-host> -U <replication-user> -D <standby-data-dir> -X stream -E -R -C -S <slot-name> -c fast
   ```

   `-E` checks the server key through the gateway.
5. Start the standby with `shared_preload_libraries=pg_tde`.

The tests confirmed streaming, encrypted tables readable on the standby over both providers, and principal key rotation
on the primary replayed on the standby (the standby fetched the new keys itself). Failover, promotion, `pg_tde_rewind`
and a standby during a gateway outage were not tested.

## pg_tde with the Vault v2 provider

pg_tde reads the token from a file (first line). It authenticates with the token only; it cannot use a client
certificate for the Vault provider.

```sql
SELECT pg_tde_add_database_key_provider_vault_v2(
  'vault', 'https://<gateway-host>:8200', 'tde', '/etc/pg_tde/token', '/etc/pg_tde/ca.pem');
-- KV write
SELECT pg_tde_create_key_using_database_key_provider('<key-name>', 'vault');
-- KV read
SELECT pg_tde_set_key_using_database_key_provider('<key-name>', 'vault');
```

When the provider is added, pg_tde reads `sys/mounts/<mount-path>` and lists the mount's metadata. A wrong token is
therefore refused at this point (the list gets 403), not only on first key use. An unknown mount gets 400
`No secret engine mount at <path>/` from `sys/mounts/<path>`, as in Vault.

Use a `WriteOnce` mount. pg_tde never overwrites a key; rotation writes a key under a new name, as with KMIP.

Only the database-scope Vault provider was exercised in the end-to-end test. The global Vault provider and pg_tde's
Vault namespace argument were not.

## Percona Server for MySQL

Percona Server for MySQL 8.4 can use the gateway as its keyring, through `component_keyring_kmip` (KMIP 1.4) or
`component_keyring_vault` (Vault KV v2). The keyring holds the InnoDB master key (tablespaces, redo and undo logs, the
`mysql` system tablespace) and the binary log master key. The settings below are what the end-to-end test
(`interop/mysql/run-e2e.sh`) uses; replace the placeholders.

Keyring components are loaded from a manifest, not with `INSTALL COMPONENT` or `--early-plugin-load`. Put a global
manifest `mysqld.my` next to the `mysqld` binary (`/usr/sbin` in Percona's packages and image):

```json
{ "components": "file://component_keyring_kmip" }
```

The component reads its global configuration file from the plugin directory (`/usr/lib64/mysql/plugin` in the image).
Both files must be in place before the data directory is initialised if the system tablespace or redo log is to be
encrypted from the start. Check the result with
`SELECT * FROM performance_schema.keyring_component_status` (`Component_status` must be `Active`).

### KMIP keyring

`component_keyring_kmip.cnf`:

```json
{
  "server_addr": "<gateway-host>", "server_port": "5696",
  "client_ca": "/etc/mysql-keyring/client.pem", "client_key": "/etc/mysql-keyring/client.key",
  "server_ca": "/etc/mysql-keyring/ca.pem",
  "tls_peer_verification": true, "tls_hostname_verification": true
}
```

`client_ca` is the client certificate, despite its name. Peer and host name verification are off by default in the
component; turn both on, and put `<gateway-host>` into the gateway certificate's subject alternative names.

Gateway side:

```json
"Namespaces": { "mysql-a": { "Backend": "<backend>", "MetadataStore": "<store>", "AllowDestroy": true } },
"Kmip": {
  "IdleTimeoutSeconds": 0,
  "ClientRules": [
    { "Name": "mysql-host-1", "Namespace": "mysql-a", "SubjectCommonName": "<client-certificate-cn>",
      "Permissions": [ "DatabaseClient", "Lifecycle", "Destroy" ] }
  ]
}
```

- **`Lifecycle`:** the keyring registers every key and then activates it.
- **`Destroy` and `AllowDestroy`:** binary log master key rotation removes keys (Revoke, then Destroy) and registers a
  key under a removed name again. A name is free again only after its object is destroyed. Without `Destroy`,
  `ALTER INSTANCE ROTATE BINLOG MASTER KEY` fails, and in the test the half-done rotation left mysqld unable to start
  ("Unable to recover binary log master key"). Whether `Destroy` can be left out when binary log encryption is off
  was not tested; the keyring also removes a probe key at every start-up and logs a warning when that is refused.
- **`Kmip:IdleTimeoutSeconds`:** the keyring keeps one KMIP connection open and does not reconnect before a request.
  After the gateway closes an idle connection, the next key operation fails ("Can't find master key from keyring")
  and only the one after it reconnects. Set `0`, or a value longer than any pause between key operations.
- Give MySQL its own namespace. Other clients (for example Percona Server for MongoDB) register keys without a name,
  and Percona reports that such keys can disturb the MySQL keyring (PS-9762).

### Vault keyring

`component_keyring_vault.cnf`:

```json
{
  "vault_url": "https://<gateway-host>:8200", "secret_mount_point": "mysql",
  "secret_mount_point_version": "AUTO", "token": "<token>",
  "vault_ca": "/etc/mysql-keyring/ca.pem", "timeout": 15
}
```

Gateway side:

```json
"Vault": {
  "Mounts": [ { "Path": "mysql", "Namespace": "mysql-a", "WritePolicy": "Versioned" } ],
  "Tokens": [
    { "Name": "mysql-host-1", "Namespace": "mysql-a", "TokenHash": "<64-hex-characters-from-token-create>",
      "Permissions": [ "DatabaseClient", "Lifecycle" ] }
  ]
}
```

- With `AUTO`, the keyring reads `<mount>/config` to detect KV v2; it lists `<mount>/metadata/` at start-up and stores
  each key at `<mount>/data/<encoded-key-id>`.
- **`Lifecycle`:** removals are soft deletes.
- **`Versioned`:** the keyring writes paths again after deleting them (a probe key at every start-up and the binary
  log key markers during rotation), which a `WriteOnce` mount refuses.
- The token is stored in the configuration file in plain text; protect that file.

### What MySQL does when the gateway is unavailable

- With an encrypted system tablespace or redo log, mysqld does not start when the keyring cannot reach the gateway or
  is refused (unmapped certificate, untrusted certificate, wrong token, wrong server CA). It starts normally once the
  gateway is back or the credential is fixed.
- With the Vault keyring, mysqld 8.4.11 aborts with a C++ assertion in that case instead of a clean error (Percona
  tracks a crash after a Vault initialisation failure as PS-11531). The effect is the same.
- Without encrypted system tablespaces, MySQL starts with the keyring disabled and cannot open encrypted tables until
  `ALTER INSTANCE RELOAD KEYRING` succeeds (MySQL's documented behaviour; not exercised by the test).

## Percona Server for MongoDB

Percona Server for MongoDB 8.0 encrypts WiredTiger data at rest with a master key held by the gateway, over KMIP
(KMIP 1.0) or the Vault KV v2 API. MongoDB Community has no encryption at rest, and MongoDB Enterprise was not tested.
The options below are what the end-to-end test (`interop/mongodb/run-e2e.sh`) uses; they work equally as
`security.kmip.*` and `security.vault.*` settings in the configuration file.

### KMIP

```sh
mongod --enableEncryption \
  --kmipServerName <gateway-host> --kmipPort 5696 \
  --kmipServerCAFile /etc/mongodb-kms/ca.pem \
  --kmipClientCertificateFile /etc/mongodb-kms/client-and-key.pem
```

The client certificate file holds the certificate followed by its private key. Gateway side, a client rule with
`"Permissions": [ "DatabaseClient", "Lifecycle" ]`: mongod registers the master key and then activates it, and it polls
the key's State attribute (`keyStatePollingSeconds`, default 900). Percona documents that mongod stops if the key is
no longer Active, so revoking the key at the gateway would take the node down; the test did not exercise this.

The keys mongod registers have no name. Keep MongoDB in its own namespace (see the MySQL section).

Rotation: stop mongod and start it once with `--kmipRotateMasterKey`. It registers a new key, re-encrypts its key
database and exits; start it normally afterwards. The old key stays at the gateway.

### Vault

```sh
mongod --enableEncryption \
  --vaultServerName <gateway-host> --vaultPort 8200 \
  --vaultServerCAFile /etc/mongodb-kms/ca.pem \
  --vaultTokenFile /etc/mongodb-kms/token \
  --vaultSecret mongo/data/<secret-path>
```

Gateway side:

```json
"Vault": {
  "Mounts": [ { "Path": "mongo", "Namespace": "mongo-a", "WritePolicy": "Versioned" } ],
  "Tokens": [ { "Name": "mongo-host-1", "Namespace": "mongo-a", "TokenHash": "<64-hex-characters-from-token-create>" } ]
}
```

- Restrict the token file to mongod's user (the test uses mode 0600).
- mongod reads `<mount>/config` and `<mount>/metadata/<secret-path>` (`max_versions`, `current_version`) before
  writing, and writes with check-and-set.
- **`Versioned`:** rotation (`--vaultRotateMasterKey`, run once like the KMIP variant) writes a new version of the same
  secret, and mongod reads the version it recorded. Keep `max_versions` (10 by default) above the number of
  rotations you will make: Percona documents that mongod refuses to rotate when the next version would remove the
oldest one (not exercised by the test).
- The default `DatabaseClient` permissions are enough.

### What MongoDB does when the gateway is unavailable

mongod does not start when it cannot read its master key: gateway down, unmapped or untrusted client certificate,
wrong token, or a gateway certificate not issued by the configured CA. It starts normally once the problem is fixed.

## MariaDB

MariaDB encrypts InnoDB tables, the redo log, Aria tables and the binary log with keys that its
`hashicorp_key_management` plugin reads from a Vault KV v2 server. MariaDB has no KMIP key management plugin. The
plugin is a separate package in some distributions (`mariadb-plugin-hashicorp-key-management` in the MariaDB Debian and
Ubuntu repositories); the official Docker image does not contain it. The end-to-end test is
`interop/mariadb/run-e2e.sh` (MariaDB 11.8.10).

The plugin only reads keys. An administrator writes them, one secret per key id, with the field `data` holding the key as
hex (32 bytes, 64 characters, for AES-256):

```sh
vault kv put -mount=mariadb 1 data="$(openssl rand -hex 32)"
vault kv put -mount=mariadb 2 data="$(openssl rand -hex 32)"
```

Key 1 is the default key id of encrypted InnoDB tables; MariaDB used key 2 for temporary files in the test, so create
both. Writing the same path again creates a new KV version, and that is how a key is rotated. With
`innodb_encryption_threads` above 0, MariaDB's background threads re-encrypt the tablespaces under the new version
(the test watched `information_schema.innodb_tablespaces_encryption` move to key version 2), and data written under
the old version stays readable.

`/etc/mysql/conf.d/keysgateway.cnf`:

```ini
[mariadbd]
plugin_load_add = hashicorp_key_management
hashicorp_key_management_vault_url = https://<gateway-host>:8200/v1/mariadb
hashicorp_key_management_token = <token>
hashicorp_key_management_vault_ca = /etc/mysql/gateway-ca.pem
innodb_encrypt_tables = ON
innodb_encrypt_log = ON
innodb_encryption_threads = 4
aria_encrypt_tables = ON
encrypt_binlog = ON
```

Gateway side:

```json
"Vault": {
  "Mounts": [ { "Path": "mariadb", "Namespace": "mariadb-a", "WritePolicy": "Versioned" } ],
  "Tokens": [
    { "Name": "mariadb-host-1", "Namespace": "mariadb-a", "TokenHash": "<64-hex-characters-from-token-create>",
      "Permissions": [ "Read", "ReadMetadata", "Locate" ] }
  ]
}
```

- The mount path is part of `vault_url`. The mount must be `Versioned`, so that a rotation can write a new version.
- The plugin's token needs only `Read`, `ReadMetadata` and `Locate`. Use a separate token with `DatabaseClient` to write
  the keys.
- The plugin keeps the newest key version for `hashicorp_key_management_cache_version_timeout` (default 60,000 ms), so a
  new version is noticed after at most that time.
- The token is stored in the configuration file in plain text; protect that file.

### What MariaDB does when the gateway is unavailable

mariadbd does not start when it cannot read its keys: gateway down, wrong token, or a gateway certificate not issued by
the configured `vault_ca`. The error log says `InnoDB: cannot enable encryption, encryption plugin is not available`.
It starts normally once the problem is fixed.

## Ceph Object Gateway (S3 server-side encryption)

The Ceph RADOS Gateway (RGW) fetches the keys for S3 SSE-KMS (`x-amz-server-side-encryption: aws:kms` with a key id) from
the gateway, either over KMIP or from a Vault KV v2 mount. RGW only reads keys: an administrator creates them first. The
end-to-end test is `interop/ceph-rgw/run-e2e.sh` (Ceph 19.2.7). RGW's Vault Transit mode is not covered.

### KMIP

```ini
[client.rgw.<name>]
rgw_crypt_s3_kms_backend = kmip
rgw_crypt_kmip_addr = <gateway-host>:5696
rgw_crypt_kmip_ca_path = /etc/ceph/gateway-ca.pem
rgw_crypt_kmip_client_cert = /etc/ceph/rgw-client.pem
rgw_crypt_kmip_client_key = /etc/ceph/rgw-client.key
rgw_crypt_kmip_kms_key_template = kg-$keyid
```

Create the key with any KMIP client: an AES-256 key named `kg-<key id>`, then Activate it. RGW sends Locate (by name) and Get
and nothing else. Gateway side, a client rule with `"Permissions": [ "Read", "ReadMetadata", "Locate" ]`.

### Vault, KV mode

```ini
[client.rgw.<name>]
rgw_crypt_s3_kms_backend = vault
rgw_crypt_vault_auth = token
rgw_crypt_vault_token_file = /etc/ceph/vault-token
rgw_crypt_vault_addr = https://<gateway-host>:8200
rgw_crypt_vault_secret_engine = kv
rgw_crypt_vault_prefix = /v1/<mount>/data
rgw_crypt_vault_ssl_cacert = /etc/ceph/gateway-ca.pem
```

Create each key as a secret with the field `key` holding 32 random bytes in base64, for example
`vault kv put -mount=<mount> ceph/bucketkey key="$(openssl rand -base64 32)"`; the S3 key id is `ceph/bucketkey`. Gateway side,
a token with `"Permissions": [ "Read", "ReadMetadata", "Locate" ]` on a KV mount. RGW reads only `GET <mount>/data/<key id>`.
RGW refuses a token file that other users can read: make it mode 0600.

### What RGW does when the gateway is unavailable

RGW did not cache keys in the test: it asked the gateway on every request. With the gateway down, reading an SSE-KMS object hangs until the S3 client times out;
unencrypted objects are not affected. With a wrong token or an unmapped client certificate, RGW answers the request with
"Failed to retrieve the actual key". Reads work again as soon as the gateway is back, without restarting RGW.

## Generic KMIP clients

### Protocol versions

The engine supports KMIP 1.0, 1.1, 1.2, 1.3, 1.4 and 2.0. A response uses the request's version. A request for a
higher minor version of a supported major version is answered with the highest supported minor of that major (for
example, 2.1 is answered as 2.0). Other versions are refused with `The protocol version is not supported.`: with
Unsupported Protocol Version in a 2.0 response when the major version is 2 or higher, otherwise with Invalid Message in
a 1.4 response. Discover Versions returns the supported list, highest first.

A KMIP 2.x request that carries KMIP 1.x payload structures (Template-Attribute, Attribute), or a 1.x request with 2.x
structures (Attributes, Attribute Reference, New or Current Attribute), is refused with Invalid Field instead of being
partly ignored.

TLS 1.2 and 1.3 only. Each client may open a new connection per request, as pg_tde does.

### Operations

| Operation | Notes |
|---|---|
| Create | Symmetric keys only, AES 128, 192 or 256 bits |
| Register | Symmetric Key, Secret Data, Opaque Object |
| Locate | Destroyed objects are left out unless the query filters on a Destroyed state |
| Get | Pre-Active and Active objects; Deactivated and Compromised objects too while `AllowGetWhenDeactivated` is true (the default) |
| Get Attributes, Get Attribute List | Also reports the vendor attribute `x-kg-material-deletion-date` |
| Add Attribute, Modify Attribute, Delete Attribute | 1.x and 2.0 forms |
| Set Attribute | 2.0 only |
| Activate | Pre-Active to Active |
| Revoke | Key or CA compromise moves the object to Compromised; any other reason moves an Active object to Deactivated |
| Destroy | Needs the `Destroy` permission and `AllowDestroy`; an Active object is refused with Permission Denied |
| Query | Operations, object types, vendor identification (`KeysGateway`) |
| Discover Versions | All supported versions, or the common ones in the client's order |

Anything else (for example Re-key, Check, Archive, Recover and cryptographic operations) gets Operation Not Supported.

Other engine behaviour:

- Batches run in order. Batch Error Continuation Option Stop (default) and Continue are supported; Undo is refused.
- At most 64 batch items per request; more get Invalid Message.
- Responses are limited to 4 MiB, and to the client's Maximum Response Size if it sends one (Response Too Large).
- Asynchronous requests and critical message extensions are refused.
- ID Placeholder is supported.
- Changeable attributes: Name, Object Group, Contact Information, Description, Comment, Application Specific
  Information, Alternative Name, Link, Object Group Member, and custom `x-` attributes. The `x-kg-` prefix (in any case)
  is reserved for the gateway and `y-` for servers; clients cannot set either. At most 128 such attributes per object,
  each value at most 4,096 bytes.
- The Activation Date can change while an object is Pre-Active, and the Deactivation Date while it is Pre-Active or
  Active. A passed Activation Date makes a Pre-Active object Active; a passed Deactivation Date makes it Deactivated.

### Username and password header credentials

By default the gateway refuses a request that carries a credential in its header, with Feature Not Supported:
`Credentials in the request header are not configured for this client; authentication uses TLS client certificates.`

Some clients always send a username and password (SecureBlackbox's high-level `KMIPClient` does). For them, a client
rule can require a credential as a second factor on top of the certificate:

1. Create the password and its hash: `KeysGateway.Server kmip-credential create <username>` (see [cli.md](cli.md)).
   The hash uses the pepper in `Kmip:CredentialPepperEnvironmentVariable` (default `KEYSGATEWAY_TOKEN_PEPPER`).
2. Set both `CredentialUsername` and `CredentialPasswordHash` on the rule.

```json
{ "Name": "app-1", "Namespace": "pg-a", "SubjectCommonName": "<client-certificate-cn>",
  "CredentialUsername": "<username>", "CredentialPasswordHash": "<64-hex-characters-from-kmip-credential-create>" }
```

Such a rule requires exactly one Username and Password credential in every request. A missing, extra or wrong
credential gets Authentication Not Successful (`Authentication failed.`); another credential type gets Feature Not
Supported (`Only Username and Password credentials are supported.`). This was tested with SecureBlackbox on KMIP 1.4.

SecureBlackbox's `TElKMIPClient` sends KMIP 1.x payloads under protocol version 2.0, which the gateway refuses. Use
KMIP 1.2–1.4 with that client.

## Vault clients

### Endpoints

All paths are under `/v1/`.

| Path | Methods | Token |
|---|---|---|
| `sys/health` | GET, HEAD | no |
| `sys/seal-status`, `sys/leader` | GET | no |
| `auth/token/lookup-self` | GET | yes |
| `auth/token/renew-self` | POST, PUT | yes |
| `sys/mounts`, `sys/mounts/<mount>` | GET | yes |
| `sys/internal/ui/mounts`, `sys/internal/ui/mounts/<path>` | GET | yes |
| `<mount>/config` | GET | yes, with `ReadMetadata` |
| `<mount>/data/<path>` | GET (`?version=`), POST and PUT (`options.cas`), PATCH (`application/merge-patch+json`), DELETE | yes |
| `<mount>/metadata/<path>` | GET, POST and PUT (`max_versions`, `cas_required`, `custom_metadata`), DELETE | yes |
| `<mount>/metadata/<folder>/` | LIST, or GET with `?list=true` | yes |
| `<mount>/delete/<path>`, `<mount>/undelete/<path>`, `<mount>/destroy/<path>` | POST, PUT (`versions`) | yes |
| Transit: `<mount>/keys/<name>` | POST, PUT (create), GET (read), DELETE | yes |
| Transit: `<mount>/keys` | LIST, or GET with `?list=true` | yes |
| Transit: `<mount>/keys/<name>/config`, `<mount>/keys/<name>/rotate` | POST, PUT | yes |
| Transit: `<mount>/encrypt/<name>`, `decrypt/<name>`, `rewrap/<name>` | POST, PUT (single, or `batch_input`) | yes |
| Transit: `<mount>/datakey/plaintext/<name>`, `datakey/wrapped/<name>` | POST, PUT | yes |

Notes:

- `sys/seal-status` reports only true facts: initialized, unsealed, no key shares, seal type `keysgateway`.
  `sys/leader` reports a server that is not an HA cluster. `vault status` and `bao status` work.
- `auth/token/lookup-self` returns the token's name as `display_name` and static fields (no expiry, no use limit). It
  never returns the token, an accessor or an entity.
- Mounts cannot be created or changed through the API; they come from the configuration.
- Request bodies are limited to 1 MiB.
- Metadata responses do not contain Vault's `created_by`, `deleted_by` and `last_updated_by` fields.
- `auth/token/renew-self` answers like `lookup-self`: tokens are configured, so there is nothing to renew.
- The gateway does not issue or revoke tokens, and has no auth methods other than configured tokens.

### Command-line clients (vault, bao)

The `vault` CLI reads `VAULT_*` variables, the `bao` CLI reads `BAO_*` variables:

```sh
export VAULT_ADDR=https://<gateway-host>:8200
export VAULT_CACERT=<path-to-ca.pem>
export VAULT_TOKEN=<token>

vault status
vault kv put -mount=<mount> <path> key=<value>
vault kv get -mount=<mount> <path>
vault kv list -mount=<mount> <folder>
```

For `bao`, use `BAO_ADDR`, `BAO_CACERT` and `BAO_TOKEN`. The tested commands are `kv put`, `kv get` (with
`-version`), `kv patch`, `kv list`, `kv metadata get`, `kv metadata delete`, `kv delete`, `kv undelete`, `kv destroy`,
`read`, `token lookup` and `status`. On a `WriteOnce` mount, a second `kv put` or `kv patch` to the same path fails.

### hvac (Python)

```python
import hvac
client = hvac.Client(url="https://<gateway-host>:8200", token="<token>", verify="<path-to-ca.pem>")
kv = client.secrets.kv.v2
kv.create_or_update_secret(path="<path>", secret={"key": "<value>"}, cas=0, mount_point="<mount>")
kv.read_secret_version(path="<path>", mount_point="<mount>", raise_on_deleted_version=True)
```

hvac's `patch` reads the secret and writes it back with check-and-set, so it needs a `Versioned` mount.

### VaultSharp (.NET)

Create the client with `TokenAuthMethodInfo` and use `V1.Secrets.KeyValue.V2` with `mountPoint: "<mount>"`. To trust
a private CA, validate the server certificate against it in `PostProcessHttpClientHandlerAction`. See
`interop/vaultsharp/Program.cs` for the tested code.

### Other KV v2 readers with a static token

These clients only read (or write) KV v2 secrets with a configured token. Each has an end-to-end test under `interop/`
that lists the Vault calls the client made (`calls.txt`).

| Client | Notes |
|---|---|
| Terraform Vault provider (`hashicorp/vault`) | Set `skip_child_token = true` in the provider block. By default the provider creates a child token (`POST auth/token/create`), which the gateway does not implement. The token also needs `ModifyAttributes`, because the provider writes the secret's metadata after each write. |
| consul-template | Reads `kv/data/<path>` and lists `kv/metadata/<folder>/`; it calls `sys/internal/ui/mounts/<path>` and `auth/token/renew-self`, which are implemented. New KV versions are rendered in daemon mode. |
| Ansible `community.hashi_vault` | The `vault_kv2_get`, `vault_read`, `vault_list` and legacy `hashi_vault` lookups, and the `vault_kv2_write` and `vault_kv2_delete` modules. The modules do not read the `ANSIBLE_HASHI_VAULT_*` variables; set the connection options with `module_defaults`. |
| Argo CD Vault Plugin (`argocd-vault-plugin generate`) | `AVP_AUTH_TYPE=token`, `AVP_KV_VERSION=2`. Annotation paths, inline `<path:...#key>` placeholders and pinned versions (`#key#version`). The test ran the plugin's command line, not Argo CD. |

### Transit (encryption as a service)

Add a Transit mount and give the application a token that may encrypt and decrypt:

```json
"Mounts": [ { "Path": "transit", "Namespace": "app-a", "Type": "Transit" } ],
"Tokens": [
  { "Name": "app-1", "Namespace": "app-a", "TokenHash": "<64-hex-characters-from-token-create>",
    "Permissions": [ "TransitClient" ], "Mounts": [ "transit" ] }
]
```

`TransitClient` is `Encrypt`, `Decrypt` and `ReadMetadata`. What each request needs:

| Request | Permissions |
|---|---|
| `encrypt`, `datakey` | `Encrypt` |
| `decrypt` | `Decrypt` |
| `rewrap` | `Encrypt` and `Decrypt` |
| read a key (`latest_version`, versions, settings) | `ReadMetadata` |
| list keys | `Locate` |
| create a key; `encrypt` to a name that does not exist yet (it creates the key) | `Create` |
| `rotate`, `config` | `Lifecycle` |
| delete a key | `Destroy`, with `AllowDestroy` on the namespace and `deletion_allowed` set on the key |

Let an administrator create and rotate the keys, so that the applications need `TransitClient` and nothing else. A key
is created with `vault write -f transit/keys/<name>`; its type is `aes256-gcm96`. Key names are ASCII letters, digits
and `_`, with `-` and `.` allowed inside the name, as in Vault.

`rewrap` needs `Decrypt` as well as `Encrypt`, because the gateway decrypts each ciphertext before it encrypts it again.
A token for a job that only rewraps can therefore also call `decrypt` and read the plaintext. Give such a job its own
token, and keep that token as safe as a decrypting client's.

Each encryption with an `aes256-gcm96` key uses a random 96-bit nonce. That is safe for about 2^32 (4 billion)
encryptions with one key version; beyond that, the chance of a repeated nonce, which breaks AES-GCM, grows too large.
Rotate a key that encrypts at a high rate well before one version reaches that count. The gateway refuses
`auto_rotate_period`, so rotate by hand or from a scheduled job (`vault write -f transit/keys/<name>/rotate`, which
needs `Lifecycle`). Old versions still decrypt, and `rewrap` moves ciphertexts to the latest version.

The gateway reads requests as Vault does, so clients that send more or less than the documentation shows still work:
POST or PUT, no body on create and rotate, `key_version` as a number or a string, `null` fields, any or no `Content-Type`,
an empty `context`, and a non-empty `context` on a key that is not derived (it is ignored, so a client that sends one on
every call works). The ciphertext has the form `vault:v<N>:` followed by padded base64. Plaintext and ciphertext are
never written to the log.

The examples use the mount `transit` and a key `<key>`.

#### Command-line clients

```sh
export VAULT_ADDR=https://<gateway-host>:8200
export VAULT_CACERT=<path-to-ca.pem>
export VAULT_TOKEN=<token>

vault write -f transit/keys/<key>
vault write transit/encrypt/<key> plaintext=$(printf '%s' 'hello' | base64)
vault write transit/decrypt/<key> ciphertext=<vault:v1:...>
vault write -f transit/keys/<key>/rotate
vault write transit/rewrap/<key> ciphertext=<vault:v1:...>
vault write -f transit/datakey/plaintext/<key>
vault read transit/keys/<key>
vault list transit/keys
```

For `bao`, use `BAO_ADDR`, `BAO_CACERT` and `BAO_TOKEN`. The tested commands also include `key_version=1`, batches (JSON on
standard input with `-`), `datakey/wrapped` with `bits=512`, `transit/keys/<key>/config` and `delete`.

#### hvac (Python)

```python
import base64, hvac
client = hvac.Client(url="https://<gateway-host>:8200", token="<token>", verify="<path-to-ca.pem>")
t = client.secrets.transit
t.create_key(name="<key>", key_type="aes256-gcm96", mount_point="transit")
ct = t.encrypt_data(name="<key>", plaintext=base64.b64encode(b"hello").decode(), mount_point="transit")["data"]["ciphertext"]
t.decrypt_data(name="<key>", ciphertext=ct, mount_point="transit")["data"]["plaintext"]
```

`rotate_key`, `rewrap_data`, `generate_data_key`, `update_key_configuration`, `delete_key` and `batch_input` were run too.
hvac's `update_key_configuration` refuses, on the client side, to set `min_encryption_version` equal to
`min_decryption_version`.

#### VaultSharp (.NET)

Use `vaultClient.V1.Secrets.Transit` with `mountPoint: "transit"`, for example `EncryptAsync(key, new
EncryptRequestOptions { Base64EncodedPlainText = ... }, "transit")`. VaultSharp sends every field of its request models,
with the default values (`exportable: false`, `auto_rotate_period: 0`, `min_decryption_version: 0`); the gateway accepts
them. See `interop/vaultsharp/TransitScenario.cs` for the tested code.

#### Spring Vault (Java)

```java
VaultTransitOperations transit = vaultTemplate.opsForTransit("transit");
String ciphertext = transit.encrypt("<key>", "hello");
String plaintext = transit.decrypt("<key>", ciphertext);
```

Spring Vault sends `key_version` as a JSON string, which the gateway accepts. A batch with a failed item gets 400 from the
gateway, as from Vault, which `VaultTransitTemplate` raises as an exception instead of returning per-item results. See
`interop/spring-vault` for the tested code.

#### Kubernetes KMS (Secrets encryption at rest)

The community vault-kubernetes-kms plugin (tag `v1.4.0`; the commit is in `interop/kubernetes-kms/README.md`) wraps the
data-encryption-key seeds of kube-apiserver with a Transit key, through Kubernetes KMS v2. Point the plugin at the gateway
and at the mount and key (the tested run used `transit` and `kms`). It authenticates with a token, calls
`auth/token/lookup-self` at start-up, and then sends `PUT` to `encrypt` and `decrypt` and reads `latest_version` from
`GET keys/<key>` as the KMS key ID. Its token needs `Encrypt`, `Decrypt` and `ReadMetadata` on the mount, which is
`TransitClient`. After a `rotate` the plugin reports the new key ID and kube-apiserver wraps new seeds with the new
version; Secrets wrapped earlier still read, and rewriting all Secrets moves them to the new version. Rotating the key
needs `Lifecycle`: give it to an administrator's token, not to the plugin's.

#### Confluent client-side field encryption

Confluent's `ENCRYPT` rule with the `hcvault` KMS driver uses a Transit key as the key-encryption key: it sends
`POST transit/encrypt/<key>` to wrap each new data key and `POST transit/decrypt/<key>` to unwrap it, with an empty
`context`. The key must exist already (the client never creates one), and the token needs `Encrypt` and `Decrypt`. The
KEK's key ID in the schema registry is the key's URL, `https://<gateway-host>:8200/transit/keys/<key>`, so the gateway
certificate must carry that host name. The tested run used the Python client (`confluent-kafka` 2.16.2) with a real Kafka
and the client's in-memory Schema Registry, not a Schema Registry server, and the mount `transit`.

## What clients see on errors

### KMIP

Failed batch items carry Result Status Operation Failed, a Result Reason and a Result Message.

| Situation | Result Reason | Result Message |
|---|---|---|
| Certificate matched no client rule (every item; then the connection closes) | Permission Denied | `The client certificate is not authorized.` |
| Rule lacks the permission | Permission Denied | `The client is not permitted to perform this operation.` |
| Destroy while `AllowDestroy` is false | Permission Denied | `Destruction is not allowed in this namespace.` |
| Destroy of an Active object | Permission Denied | `An Active object cannot be destroyed; revoke it first.` |
| Header credential sent, rule has none | Feature Not Supported | see above |
| Wrong, missing or extra header credential | Authentication Not Successful | `Authentication failed.` |
| Duplicate name | Invalid Field (1.x), Non Unique Name Attribute (2.0) | `The name is already in use in this namespace.` |
| Unknown object | Item Not Found (1.x), Object Not Found (2.0) | |
| Destroyed object | Illegal Operation (1.x), Object Destroyed (2.0) | `The object has been destroyed.` |
| Wrong lifecycle state | Illegal Operation (1.x), Wrong Key Lifecycle State (2.0) | |
| Unsupported operation | Operation Not Supported | `The operation is not supported.` |
| Rate limit exceeded (every item) | General Failure | `Rate limit exceeded; retry later.` |
| Material store or KEK service unavailable | General Failure | `A backend is temporarily unavailable.` |
| Too many batch items | Invalid Message | `The request has more than 64 batch items.` |
| Malformed TTLV | Invalid Message | `The request is not a valid TTLV message.` |

An untrusted, expired or wrong-purpose certificate never gets a KMIP response: the TLS handshake fails.

### Vault

Errors use Vault's format, `{"errors":["<message>"]}`, and every response has `Cache-Control: no-store`.

| Status | Example messages | Cause |
|---|---|---|
| 400 | `check-and-set parameter did not match the current version` | wrong `cas`, or a second write to a `WriteOnce` path |
| 400 | `check-and-set parameter required for this call` | `cas_required` is set and no `cas` was sent |
| 400 | `No secret engine mount at <path>/` | `sys/mounts/<path>` for an unknown mount |
| 400 | `failed to parse JSON input`, `invalid value in request body`, `invalid request path`, `invalid version number` | malformed request |
| 403 | `permission denied` | missing or unknown token, a mount outside the token's scope, or a missing permission |
| 403 | `preflight capability check returned 403, ...` | `sys/internal/ui/mounts/<path>` for a path the token cannot use (the CLIs' preflight) |
| 404 | (empty `errors`) | secret, version or folder not found; an empty list; a deleted or destroyed version (with the full envelope and `data.data` null) |
| 404 | `unsupported path` | a path under a mount that is not an endpoint of the mount's type (KV v2 or Transit) |
| 405 | `unsupported operation` | method not supported on that path |
| 409 | `concurrent modification; retry the request` | too many concurrent writes to one secret |
| 413 | `request body too large` | body over 1 MiB |
| 415 | `PATCH requires Content-Type application/merge-patch+json` | PATCH without that content type |
| 429 | `request path "<path>": rate limit quota exceeded` | rate limit; the response has `Retry-After: 1` |
| 500 | `internal error` | integrity failure, for example a KEK that refuses to unwrap or a `RootKeyCheck` mismatch |
| 503 | `backend temporarily unavailable` | material store or KEK service unavailable |

Transit errors use the same format and, for the requests the gateway serves, Vault's texts, for example:

| Status | Example messages | Cause |
|---|---|---|
| 400 | `cipher: message authentication failed` | a ciphertext that was changed, cut short, or made by another key |
| 400 | `ciphertext or signature version is disallowed by policy (too old)` | the version is below the key's `min_decryption_version` |
| 400 | `invalid ciphertext: version is too new`, `invalid ciphertext: no prefix` | a ciphertext that is not from this key |
| 400 | `error deleting policy <name>: deletion is not allowed for this key` | delete of a key whose `deletion_allowed` is false |
| 403 | `permission denied` | a missing permission, also an `encrypt` that would have to create the key without `Create` |

A batch with a failed item gets 400 (a rewrap batch gets 200), with a `batch_results` entry for every item and an `error`
in each failed one; `partial_failure_response_code` in the request sets the status when only some items fail. As in
Vault, it applies to encrypt and decrypt batches only; a value outside 200 to 599, and 204, 205 and 304, which cannot
carry the batch results, are ignored and the status stays 400 (Vault takes 1 to 599). The audit event records what happened, not the chosen status: `outcome=success` when any item
succeeded, with the status and the item counts in its detail (`detail="429 items=10 failed=3"`).

For pg_tde's own messages and what to do about them, see [troubleshooting.md](troubleshooting.md).
