# Connecting clients

KeysGateway speaks two protocols:

| Protocol | Default endpoint | Client authentication | Typical client |
|---|---|---|---|
| KMIP 1.0–1.4 and 2.0 (TTLV over TLS) | TCP 5696 | TLS client certificate, matched by a client rule; optional username and password as a second factor | pg_tde KMIP provider, PyKMIP, SecureBlackbox |
| Vault-compatible KV v2 API | `https://0.0.0.0:8200` | Vault token (`X-Vault-Token` or `Authorization: Bearer`) | pg_tde Vault v2 provider, `vault` and `bao` CLIs, hvac, VaultSharp |

Each client identity (client rule or token) belongs to exactly one namespace. A client sees only the keys and secrets of
its namespace. See [concepts.md](concepts.md) for namespaces and [configuration.md](configuration.md) for every setting.

## What has been tested

| Client | Version | Protocol | Result |
|---|---|---|---|
| Percona pg_tde (official image `percona-distribution-postgresql:18.7`) | 2.2.2 | KMIP 1.4 and Vault v2 | 73 of 73 end-to-end checks (`interop/pgtde/run-e2e.sh`) |
| Percona pg_tde (image built from the tagged source) | 2.3.0 | KMIP 1.4 and Vault v2 | 73 of 73 checks |
| PyKMIP | 0.11.0 | KMIP 1.4 and 2.0 | 19 of 19 steps in each version |
| SecureBlackbox `TElKMIPClient` | — | KMIP 1.2, 1.3, 1.4 | 16 of 16 steps; also with a header credential on 1.4 |
| HashiCorp `vault` CLI | 2.2.2 | Vault KV v2 | 21 of 21 steps |
| OpenBao `bao` CLI | 2.7.3 | Vault KV v2 | 21 of 21 steps |
| hvac (Python) | 2.4.0 | Vault KV v2 | 21 of 21 steps |
| VaultSharp (.NET) | 1.17.5.1 | Vault KV v2 | 21 of 21 steps |

All of these runs used the SQLite stores and the development key protector. The AWS and Azure backends are tested only
against SDK fakes; no client has been run against a gateway that uses live AWS or Azure services.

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
| `ReadMetadata` | Get Attributes, Get Attribute List | read secret metadata |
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

- A mount is a KV v2 engine at a path. `WriteOnce` (the default) refuses a second write to a path whose latest version
  exists and is not destroyed, also after a soft delete. Use it for database keys, which must never change. `Versioned`
  gives standard Vault semantics.
- A token may use every mount of its namespace, or only the mounts listed in its `Mounts`.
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
  Information, Alternative Name, Link, Object Group Member, and custom `x-` and `y-` attributes. The `x-kg-` prefix is
  reserved. At most 128 such attributes per object, each value at most 4,096 bytes.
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
| `sys/mounts`, `sys/mounts/<mount>` | GET | yes |
| `sys/internal/ui/mounts`, `sys/internal/ui/mounts/<path>` | GET | yes |
| `<mount>/config` | GET | yes |
| `<mount>/data/<path>` | GET (`?version=`), POST and PUT (`options.cas`), PATCH (`application/merge-patch+json`), DELETE | yes |
| `<mount>/metadata/<path>` | GET, POST and PUT (`max_versions`, `cas_required`, `custom_metadata`), DELETE | yes |
| `<mount>/metadata/<folder>/` | LIST, or GET with `?list=true` | yes |
| `<mount>/delete/<path>`, `<mount>/undelete/<path>`, `<mount>/destroy/<path>` | POST, PUT (`versions`) | yes |

Notes:

- `sys/seal-status` reports only true facts: initialized, unsealed, no key shares, seal type `keysgateway`.
  `sys/leader` reports a server that is not an HA cluster. `vault status` and `bao status` work.
- `auth/token/lookup-self` returns the token's name as `display_name` and static fields (no expiry, no use limit). It
  never returns the token, an accessor or an entity.
- Mounts cannot be created or changed through the API; they come from the configuration.
- Request bodies are limited to 1 MiB.
- Metadata responses do not contain Vault's `created_by`, `deleted_by` and `last_updated_by` fields.
- The gateway does not issue, renew or revoke tokens, and has no auth methods other than configured tokens.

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
| 404 | `unsupported path` | a path under a mount that is not a KV v2 endpoint |
| 405 | `unsupported operation` | method not supported on that path |
| 409 | `concurrent modification; retry the request` | too many concurrent writes to one secret |
| 413 | `request body too large` | body over 1 MiB |
| 415 | `PATCH requires Content-Type application/merge-patch+json` | PATCH without that content type |
| 429 | `request path "<path>": rate limit quota exceeded` | rate limit; the response has `Retry-After: 1` |
| 500 | `internal error` | integrity failure, for example a KEK that refuses to unwrap or a `RootKeyCheck` mismatch |
| 503 | `backend temporarily unavailable` | material store or KEK service unavailable |

For pg_tde's own messages and what to do about them, see [troubleshooting.md](troubleshooting.md).
