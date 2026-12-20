# Concepts

This page explains how KeysGateway works. It is for operators who deploy it and for integrators who connect clients
to it. For settings, see [configuration.md](configuration.md). For the security model, see [security.md](security.md).
For what is not supported, see [limitations.md](limitations.md).

## What KeysGateway is

KeysGateway is a key server for database encryption clients. Its main client is Percona pg_tde. It offers two
protocols and keeps the keys in a cloud key service, a cloud secret store or a local database:

- a **KMIP server** (TTLV over mutual TLS, KMIP 1.0 to 1.4 and 2.0);
- a **HashiCorp-Vault-compatible API** (KV version 2 secrets engine and Transit engine, static tokens, over HTTPS).

Clients get their raw key bytes back. pg_tde, for example, uses the key it fetches as its own wrapping key. The gateway
never stores those bytes in clear: each key is encrypted with a fresh data key, and that data key is wrapped by a
key-encryption key (KEK) in AWS KMS or Azure Key Vault.

```mermaid
flowchart LR
  subgraph Clients
    A[pg_tde KMIP provider]
    B[pg_tde Vault provider / Vault clients]
  end
  subgraph Gateway[KeysGateway process]
    K[KMIP listener<br/>mTLS, port 5696]
    V[Vault API<br/>HTTPS, port 8200]
    C[Core services<br/>objects, KV, Transit, envelope, MACs]
    R[Reconciler]
    H[Health / readiness]
  end
  M[(Metadata store<br/>SQLite)]
  S[(Material store<br/>Secrets Manager, Key Vault Secrets<br/>or SQLite)]
  P[Key protector / KEK<br/>AWS KMS or Azure Key Vault key]
  A --> K --> C
  B --> V --> C
  C --> M
  C --> S
  C --> P
  R --> C
  H --> C
```

## The two protocols

| | KMIP | Vault API |
|---|---|---|
| Transport | TTLV over TLS 1.2 or 1.3 with a mandatory client certificate | HTTP/1.1 or HTTP/2 over TLS 1.2 or 1.3 |
| Default port | 5696 (`Kmip:Port`) | 8200 (`Vault:Url`) |
| Who the client is | the first client rule that matches its certificate | the static token it presents |
| What it stores | managed objects: symmetric keys, Secret Data, Opaque Objects | KV v2 secrets with versions; Transit keys with versions |
| Versions | KMIP 1.0, 1.1, 1.2, 1.3, 1.4 and 2.0 | KV v2 and Transit plus a small set of `sys/` endpoints |
| pg_tde provider | `pg_tde_add_*_key_provider_kmip` | `pg_tde_add_*_key_provider_vault_v2` |

Both run in one process. You can turn either off (`Kmip:Enabled`, `Vault:Enabled`). The two protocols do not share
objects: a key registered over KMIP is not visible as a KV secret or a Transit key, and the reverse.

Client set-up for each protocol is in [clients.md](clients.md).

## Namespaces

A namespace is the unit of isolation. Every principal belongs to exactly one namespace, and every request is
authorized against that namespace only.

- Each namespace names one backend (material store plus key protector) and one metadata store
  (`Namespaces:<id>:Backend`, `Namespaces:<id>:MetadataStore`).
- Every storage key and every material record is partitioned by namespace. Locate and LIST never cross namespaces.
- Each namespace has its own root key, its own derived keys and its own destroy settings.
- Namespace identifiers are lowercase letters, digits and single hyphens, 1 to 63 characters.

Several namespaces can share one backend and one metadata store. Names are unique within a namespace, not across
namespaces.

## Principals and permissions

A principal is an authenticated client. It has an identifier (used in audit events), one namespace and a set of
permissions. Everything not granted is denied.

**KMIP principals.** A client must present a certificate that chains to a CA in `Kmip:TrustedClientCaPaths` and allows
client authentication. The gateway then walks `Kmip:ClientRules` in order. The first rule whose criteria all match gives
the principal. A rule can match on:

- `SubjectCommonName` (the CN attribute only);
- `SanDns`, `SanUri`, `SanEmail`;
- `Issuer` (the issuer distinguished name);
- `CertificateSha256` or `SpkiSha256` (fingerprints).

A rule may also require a KMIP Username and Password credential in every request header, as a second factor
(`CredentialUsername`, `CredentialPasswordHash`). A valid certificate that matches no rule gets one Permission Denied
response, and then the connection is closed.

**Vault principals.** A client sends a token in `X-Vault-Token` or `Authorization: Bearer`. Tokens are created with
`KeysGateway.Server token create`. The configuration holds only a keyed hash of each token (`Vault:Tokens:<n>:TokenHash`).
Each token names a namespace, its permissions, and the mounts it may use. A missing or unknown token gets 403
`permission denied`. A mount is either a KV mount or a Transit mount; the mount list of a token may name both kinds.
An empty list covers every KV mount of the namespace and no Transit mount: a token reaches a Transit mount only when its
list names it.

**Permissions.** Rules and tokens list permissions by name. The default for both is `DatabaseClient`.

| Permission | KMIP operations | Vault KV operations | Vault Transit operations |
|---|---|---|---|
| `Read` | Get | read `data/` | none |
| `ReadMetadata` | Get Attributes, Get Attribute List | read `metadata/<path>` and the mount's `config` | read `keys/<name>` |
| `Locate` | Locate | LIST `metadata/` | LIST `keys` |
| `Create` | Register, Create | write `data/` (POST, PUT; PATCH also needs `Read`) | create `keys/<name>`; also lets `encrypt` create a missing key |
| `ModifyAttributes` | Add, Modify, Delete and Set Attribute | write `metadata/<path>` | none |
| `Lifecycle` | Activate, Revoke; changing Activation or Deactivation Date (with `ModifyAttributes`) | soft delete, undelete | `keys/<name>/rotate`, `keys/<name>/config` |
| `Destroy` | Destroy (also needs `AllowDestroy` on the namespace) | `destroy/`, delete `metadata/` (also needs `AllowDestroy`) | delete `keys/<name>` (also needs `AllowDestroy` and the key's `deletion_allowed`) |
| `Encrypt` | none | none | `encrypt/`, `datakey/`, and `rewrap/` (which also needs `Decrypt`) |
| `Decrypt` | none | none | `decrypt/`, and `rewrap/` (which also needs `Encrypt`) |
| `Admin` | defined, not used by any operation today | defined, not used by any operation today | defined, not used by any operation today |
| `DatabaseClient` | shorthand for `Read`, `ReadMetadata`, `Locate`, `Create` | same | create, read and list keys |
| `TransitClient` | none | none | shorthand for `Encrypt`, `Decrypt`, `ReadMetadata`: what an application that only encrypts and decrypts needs |

KMIP Query and Discover Versions need no permission, but they still need a certificate that matches a rule.

## Managed objects (KMIP)

A managed object has an identifier, a kind, a state, names, attributes and one immutable piece of material.

- **Identifiers** are random 128-bit values, encoded as 26 base32 characters. They are never reused.
- **Kinds:** Symmetric Key, Secret Data and Opaque Object. Create generates AES keys of 128, 192 or 256 bits. Register
  accepts client-supplied material.
- **Names** are unique within the namespace. A name that is already taken is refused (KMIP 1.x Invalid Field, 2.0 Non
  Unique Name Attribute). An object can have up to 16 names.
- **Material never changes.** There is no operation that replaces the bytes of an existing object.
- **Attributes.** Name, Object Group, Contact Information, Description, Comment, Application Specific Information,
  Alternative Name, Link, Object Group Member and custom `x-` attributes can be changed. Attributes whose meaning the
  gateway does not implement are refused, never stored silently. The `x-kg-` prefix is reserved for the gateway, and
  `y-` attributes are reserved for servers, so clients cannot set them.

### Lifecycle states

The gateway follows the KMIP state machine. Every change is a compare-and-swap on the object's metadata document, and
the transition is checked inside that loop. So a racing Activate can never bring back a destroyed object.

```mermaid
stateDiagram-v2
  [*] --> PreActive: Register / Create
  [*] --> Active: Register / Create with Activation Date <= now
  PreActive --> Active: Activate, or Activation Date passes
  PreActive --> Deactivated: Deactivation Date passes
  Active --> Deactivated: Revoke (other reason), or Deactivation Date passes
  PreActive --> Compromised: Revoke (key or CA compromise)
  Active --> Compromised: Revoke (key or CA compromise)
  Deactivated --> Compromised: Revoke (key or CA compromise)
  PreActive --> Destroyed: Destroy
  Deactivated --> Destroyed: Destroy
  Compromised --> DestroyedCompromised: Destroy
  Destroyed --> DestroyedCompromised: Revoke (key or CA compromise)
```

Rules that matter for clients:

- **Get works on Pre-Active and Active objects.** pg_tde never activates its keys, so this is required.
- **Get on Deactivated and Compromised objects** works by default, so a database can still decrypt old data.
  `Namespaces:<id>:AllowGetWhenDeactivated: false` turns this off.
- **Destroyed objects** cannot be read. Locate leaves them out unless the query filters on a Destroyed state, so a name
  re-used after Destroy still gives exactly one hit.
- **An Active object cannot be destroyed.** Revoke it first.
- **Dates drive the state.** An Activation Date that has passed makes a Pre-Active object Active. A Deactivation Date
  that has passed makes a Pre-Active or Active object Deactivated. The state is computed when the object is read.

## KV v2 secrets (Vault)

The Vault API serves KV version 2 mounts. Mounts are defined in the configuration (`Vault:Mounts`), each bound to one
namespace. Requests resolve to a mount by the longest matching path prefix, so a mount path such as `tde/data` works
next to `tde`.

- **A secret** is a path inside a mount. Its value is the client's JSON object, stored byte for byte.
- **Versions.** Each write creates a new version. Check-and-set (`options.cas`) is exact. Concurrent writers get
  consecutive version numbers.
- **`max_versions`.** When a secret has more versions than allowed (default 10; `Vault:Mounts:<n>:MaxVersions` or the
  secret's own setting), the oldest versions are removed from the secret. Their material follows the namespace's
  destroy policy, as after a destroy (kept for the grace period under `Grace`, purged at once only under `Purge`).
- **Soft delete and undelete** hide and restore versions. **Destroy** and **delete metadata** remove material and need
  the `Destroy` permission and `AllowDestroy` on the namespace. After a metadata delete, the next write starts a new
  secret (a new generation).

Each mount has a write policy (`Vault:Mounts:<n>:WritePolicy`):

| Policy | Behaviour |
|---|---|
| `WriteOnce` (default) | A write to a path whose latest version exists and is not destroyed fails with Vault's check-and-set error. This also applies after a soft delete. Database keys must never change. |
| `Versioned` | Standard Vault semantics. Every write creates a version. |

The supported endpoints are listed in [limitations.md](limitations.md#vault-api-coverage).

## Transit keys (Vault)

A Vault mount whose `Type` is `Transit` (`Vault:Mounts:<n>:Type`) serves Vault's Transit engine: encryption as a
service. The client never sees the key. It sends data to `encrypt` and keeps the ciphertext it gets back, and later
sends that ciphertext to `decrypt`. Applications use it to wrap their own data keys, and some products use it as their
key service.

- **A key** has a name inside its mount, a type (`aes256-gcm96`: AES-256-GCM with a random 12-byte nonce and no
  additional data) and settings. It is created with `keys/<name>`, or by the first `encrypt` to a name that does not
  exist yet, when the token also has `Create`. Keys of different mounts are independent, also when they have the same
  name, and a Transit key never collides with a KV path.
- **The key document** holds the settings (`min_decryption_version`, `min_encryption_version`, `deletion_allowed`) and
  the list of versions. It lives in the metadata store and is signed with a MAC like every other metadata document, so a
  document that was changed or replaced is detected. It is read fresh for every request.
- **Versions.** `rotate` adds a version (at most 1,000 per key). `encrypt` uses the latest version, or the version the
  request names (not below `min_encryption_version`). Raising `min_decryption_version` makes the gateway refuse older
  versions at once, on every instance. Each version has its own material record in the material store, enveloped like
  every other record: encrypted under its own data key, which the KEK wraps.
- **The ciphertext** is `vault:v<N>:` followed by the standard base64 of the 12-byte nonce, the encrypted data and the
  16-byte tag. `<N>` is the version of the key that made it, so `decrypt` and `rewrap` pick the right version themselves.
  `rewrap` decrypts and encrypts again under the latest version without the plaintext leaving the gateway.
- **Batches and data keys.** Every encrypt, decrypt and rewrap request can carry up to 1,000 items (`batch_input`).
  `datakey/plaintext/<name>` and `datakey/wrapped/<name>` generate a random data key of 128, 256 (the default) or 512
  bits and return it encrypted, and for `plaintext` also in clear.
- **The key cache.** The gateway does the encryption itself. To avoid a KMS call per request it keeps unwrapped key
  versions in process memory (`Cache:TransitKeyTtl`, `Cache:TransitKeyCapacity`; see [Caching](#caching)). A cached
  version is used only while the freshly read key document still lists it with the same material MAC. Expired versions
  are zeroed by a sweep every quarter of the TTL, so a version stays in memory for at most 1.25 × `Cache:TransitKeyTtl`.
- **Deleting a key** needs `Destroy`, `AllowDestroy` on the namespace and `deletion_allowed` on the key. All its versions
  are then destroyed under the namespace's destroy policy. Creating the name again starts a new, unrelated key:
  ciphertext made by the old key can no longer be decrypted. Each delete and re-create adds a generation of the key
  document; the gateway finds the live one in a few reads, however many generations the name has.

The supported endpoints are listed in [limitations.md](limitations.md#vault-api-coverage), and how Transit differs from
Vault in [Transit: deliberate differences from Vault](limitations.md#transit-deliberate-differences-from-vault).

## Metadata and material

Every object and every KV version has two parts, kept in two different stores:

| | Metadata store | Material store |
|---|---|---|
| Holds | names, attributes, state, dates, KV version lists, index entries, the wrapped namespace root key | one encrypted record per object or KV version |
| Changes | small documents, changed by compare-and-swap | records are written once and never changed |
| Needs | atomic create-if-absent and compare-and-swap with consistent reads | put, get by id, delete, list |
| Implementations | SQLite (`MetadataStores:<n>:Type: Sqlite`) | AWS Secrets Manager, Azure Key Vault secrets, SQLite (`SqliteMaterial`) |
| Integrity | every document carries a MAC | every record is authenticated by AES-GCM |

The split exists because the cloud secret stores cannot give the consistency that unique names, versions and lifecycle
state need. Material records have random identifiers, so the eventual consistency of a secret store does no harm.

**Names and paths in storage keys are hashed.** Name index entries, Object Group index fields and KV container keys use
a keyed hash (HMAC-SHA-256 under `K_name`, see below). A store listing therefore does not confirm a guessed name. The
document bodies themselves are not encrypted: they contain names, KV paths and attributes in clear, protected by a MAC.

**Registration is crash-safe.** Register writes a Provisional document, claims the names, stores the material, and then
switches the document to Committed by compare-and-swap. An interrupted registration stays Provisional and invisible.
After 15 minutes the reconciler abandons it and deletes its material with the backend recovery window (at least 7
days), and the name can be claimed again.

**Material store notes:**

- **AWS Secrets Manager:** one secret per record, named `{prefix}/{namespace}/{recordId}`. A record holds at most
  65,535 bytes.
- **Azure Key Vault secrets:** one secret per record, named `{prefix}-{namespace}-{recordId}`, stored as base64. A
  record holds at most 18 KiB.
- **SQLite material store:** for deployments that use only the cloud key service. The database file is then the only
  copy of every key. It needs `AcknowledgeSingleCopy: true`, and in Production mode a `BackupDirectory`. See
  [operations.md](operations.md).

The record size includes envelope overhead, so a KV secret must be somewhat smaller than these limits.

## Envelope encryption

Every material record is sealed like this:

1. A fresh 256-bit data key (DEK) is generated for the record.
2. The plaintext is a small sealed descriptor followed by the material. The descriptor holds what is needed to rebuild
   the metadata if the metadata store is lost: namespace, identifier, kind, creation time, initial state, names and
   groups given at creation, and for KV versions the mount, path and version number.
3. The plaintext is encrypted with AES-256-GCM (96-bit random nonce, 128-bit tag).
4. The additional authenticated data is a cleartext header (format, namespace, object identifier, record identifier,
   kind, algorithm, length) plus the identity of the wrapping key. The header is authenticated in its canonical form:
   the gateway re-serialises it before checking, so whitespace or unknown JSON members in a stored header are not
   detected, but nothing they could change has a meaning. The wrapped key and the ciphertext are authenticated byte
   for byte.
5. The DEK is wrapped by the namespace's key protector (the KEK), bound to the namespace and object:
   - **AWS KMS:** `Encrypt` with an encryption context. Unwrap accepts only the configured key and the ARNs in
     `Backends:<n>:Protector:AllowedKeyArns`.
   - **Azure Key Vault:** `WrapKey` with RSA-OAEP-256 (default) or A256KW (`Backends:<n>:Protector:Algorithm`). The
     context is bound by a hash prefix inside the wrapped plaintext. Unwrap accepts only versions of the configured key in
     the configured vault.
   - **Development protector:** local AES-GCM, for development only. It is refused in Production mode. Without
     `DevelopmentKeyEnvironmentVariable` it uses a random key per process, so stored data is unreadable after a restart;
     a named variable that is unset or malformed is a start-up error.

On read, the gateway checks that the record header matches the metadata, unwraps the DEK, decrypts, and then checks the
material MAC from the metadata. Reading plaintext therefore needs read access to the material store **and** unwrap rights
on the KEK.

## Namespace root key and derived keys

Each namespace has a random 256-bit root key. It is wrapped by the namespace's KEK and stored in the metadata store
(`ns:root`). The first gateway instance that needs it creates it with create-if-absent; others read it. It is unwrapped
once per process and kept in memory.

Two keys are derived from it with HKDF-SHA-256:

| Key | Used for |
|---|---|
| `K_meta` | MACs over every metadata document and index entry (bound to namespace and storage key), and the material MAC (HMAC of the plaintext material, bound to the object identifier) |
| `K_name` | keyed hashes of names, Object Groups and KV paths in storage keys |

A document that fails its MAC is treated as corrupt, and the request fails. The material MAC proves that the bytes
returned are the bytes registered. It is keyed, so it cannot be brute-forced offline from store contents.

### The root-key check value

The root-key document cannot carry a MAC, because the MAC keys come from it. A third value is therefore derived from the
root key: a 128-bit check value, written as 32 lowercase hexadecimal characters.

- While `Namespaces:<id>:RootKeyCheck` is not set, the gateway logs the value once per process (warning, event 1010).
  `admin check` prints it too.
- When it is set, a root-key document that does not match makes the namespace refuse requests and fail readiness. A
  missing document is refused too; no new root key is created.
- `admin rebuild-metadata` creates a new root key on purpose and prints its new check value.

Pin this value in production. See [security.md](security.md#hardening-checklist).

## Destroy

Destroy is final in KMIP terms. It needs the `Destroy` permission and `Namespaces:<id>:AllowDestroy: true` (default
false). What happens:

1. **At once:** the state becomes Destroyed (or Destroyed Compromised), the Destroy Date and the material deletion date
   are set, and Get is refused on every instance. The metadata stays as a tombstone.
2. **Tagging:** the material record is tagged as destroyed in the same request. Every material store then refuses to
   return it, so metadata rolled back to before the Destroy still cannot reach the material. If the backend is
   unavailable, the reconciler retries.
3. **Backend deletion,** set by `Namespaces:<id>:DestroyPolicy`:

| `Mode` | When backend deletion is requested | Recovery after that |
|---|---|---|
| `Grace` (default) | after `Days` days (default 30) | the backend window, `BackendRecoveryDays` (default 7) |
| `Immediate` | at once | the backend window, `BackendRecoveryDays` |
| `Purge` | at once | none (force delete) |

The backend clamps the requested window to its own range: Secrets Manager accepts 7 to 30 days. Key Vault applies the
vault's fixed soft-delete retention (7 to 90 days, set when the vault is created). Get Attributes reports the planned
deletion date in the vendor attribute `x-kg-material-deletion-date`.

**KV versions follow the same policy.** Vault `destroy/` and `DELETE metadata/` refuse the version's data at once, tag
its material as destroyed, and request backend deletion when `DestroyPolicy` says so, exactly as for objects.

**Name re-use** works through generations. Name index entries and KV containers carry a generation number. After a
Destroy or a metadata delete, re-creating the name writes the next generation. Material records always have fresh random
identifiers, so a backend name reservation during a recovery window never blocks a re-create.

## Caching

| Cache | What it holds | Default | Setting |
|---|---|---|---|
| Ciphertext cache | encrypted material records, LRU by count | on, 10,000 records per backend | `Backends:<n>:Store:CacheCapacity` (0 turns it off) |
| Plaintext cache | decrypted material in pinned memory, zeroed on eviction | off | `Cache:PlaintextTtl`, 0 to 5 minutes |
| Transit key cache | unwrapped Transit key versions in pinned memory, zeroed on eviction | on, 15 minutes, 10,000 versions | `Cache:TransitKeyTtl`, 0 to 24 hours; `Cache:TransitKeyCapacity`, 0 to 1,000,000 (0 turns either off) |
| Namespace keys | the unwrapped root key and derived keys | always, per process | none |

Metadata is always read fresh. State, permissions and Destroy are checked on every request, before any cached material
is used. Cached plaintext is checked against the material MAC before it is returned. Destroy removes the instance's own
cached copies at once.

The plaintext cache absorbs bursts and short KEK outages. The price is plaintext in process memory for up to the TTL.
The gateway logs a warning at start-up when the plaintext cache is on. The Transit key cache holds unwrapped key
material in process memory in the same way, but it is on by default and logs no such warning. It is not the plaintext
cache and is set separately. When a Transit key version is destroyed, the instance that did it removes its cached copy at
once.

Caches are per process. Another instance can keep serving a copy it cached before a Destroy: until it restarts or evicts
the entry (ciphertext cache), or until the TTL ends (plaintext cache). See [security.md](security.md#accepted-risks).

## The reconciler

A background service runs in every gateway process, every `ReconcileInterval` (default 5 minutes), for every namespace.
Its work is idempotent, so several instances can run it at once. It:

- abandons Provisional registrations older than 15 minutes and deletes their material with the backend recovery
  window (at least 7 days);
- tags the material of destroyed objects and destroyed KV versions that is not yet tagged, and requests backend
  deletion once the destroy policy says it is due. This also retries whatever failed at destroy time because the backend
  was unavailable.

It never removes Committed objects. It does not delete other unreferenced material records; `admin check` reports those
as warnings (see [cli.md](cli.md)).

## Health and readiness

| Endpoint | Meaning |
|---|---|
| `GET /health/live` | the process serves requests |
| `GET /health/ready` | the last readiness run passed |

Both are served on the Vault endpoint. With `Health:Url` set, they are also served on a separate plain-HTTP endpoint that
serves nothing else and must use a different port from the Vault API.

The readiness checks run in the background every `Health:Interval` (default 30 seconds). A probe only reads the last
result, so probes never cause cloud calls. Each run checks that every namespace's metadata store answers and its root key
unwraps with the KEK, and that every backend component is reachable. Until the first run completes, readiness answers 503.
The response names checks only as `namespace-N` and `backend-N` with Healthy or Unhealthy; details go to the log.

At start-up the gateway also checks every KEK and vault. An unsafe KEK (for example disabled, wrong key type, or an
Azure vault without purge protection) refuses start-up in Production mode and is logged as a warning in Development mode.

Vault's own `sys/health`, `sys/seal-status` and `sys/leader` also answer without a token, for Vault clients.

## Request walk-through: pg_tde fetches a key over KMIP

pg_tde opens a new TLS connection for each key call. To fetch a key it sends Locate, then a batch of Get and Get
Attributes.

1. **Connection.** The listener accepts the TCP connection. At most 256 TLS handshakes may be in progress, 8 per source
   address (an IPv6 /64 network counts as one address). A connection that does not send its whole TLS ClientHello
   within 5 seconds is closed. A connection slot (`Kmip:MaxConnections`, default 256) is taken only after the handshake,
   and only by a certificate that matches a client rule; any other certificate keeps its handshake slot, gets one denied
   response and must send its request within the handshake timeout.
2. **TLS.** TLS 1.2 or 1.3 with the modern cipher policy. The client certificate is required and must chain to a
   configured client CA, with the client-authentication EKU.
3. **Principal.** The first matching client rule gives the namespace and permissions.
4. **Message.** The TTLV message is read with a size limit (1 MiB, checked from the header before allocation) and a
   30-second message timeout. The parser is strict and bounded.
5. **Engine.** The protocol version is negotiated (pg_tde uses 1.4). The header is checked. The batch may hold at most 64
   items. The rate limit is applied, one permit per item. If the rule requires a header credential, it is checked.
6. **Locate** by Name and Object Type. The name is hashed with `K_name` and looked up in the name index. Only objects
   whose verified document is Committed and not destroyed count. pg_tde expects exactly one hit.
7. **Get.** The gateway checks `Read`, reads the object document and verifies its MAC, computes the effective state, and
   checks that the state allows Get. It then fetches the material record (from the ciphertext cache if present),
   unwraps the DEK with the KEK (one KMS `Decrypt` or Key Vault `UnwrapKey` call), decrypts, checks the header against
   the metadata, and verifies the material MAC. The key is returned in a Raw key block.
8. **Get Attributes** reads and verifies the object document again and returns the State attribute.
9. **After the response.** One audit event is written per batch item. Request and response buffers are zeroed.

## Request walk-through: a Vault KV read

pg_tde reads a key with `GET /v1/<mount>/data/<name>` and takes `data.data.key` from the response.

1. **HTTPS.** Kestrel terminates TLS 1.2 or 1.3. On Windows a connection with a cipher suite outside the policy is
   dropped after the handshake.
2. **Path.** The path is taken from the raw request target and percent-decoded once. `.` and `..` segments are refused
   with 400.
3. **Token.** The token is read from `X-Vault-Token`, else `Authorization: Bearer`. Its HMAC-SHA-256 under the pepper
   is compared in constant time with every configured hash. The rate limit is applied per token (per remote address for
   requests without a valid token). No match gives 403.
4. **Mount.** `X-Vault-Namespace`, if present, is prefixed to the path. The mount is resolved by longest prefix, among the
   token's own mounts only.
5. **Read.** The gateway checks `Read`, computes the container key from the keyed hash of mount and path, reads the
   container and verifies its MAC. It picks the requested version (`?version=N`) or the latest. A deleted or destroyed
   version gives 404 with its metadata in the body. Otherwise the material is read, unwrapped, decrypted and checked
   against the material MAC, exactly as for KMIP.
6. **Response.** The Vault JSON envelope with `data` and `metadata`, `Cache-Control: no-store`. The response buffer is
   zeroed after use. One audit event is written.

## Request walk-through: a Transit encrypt

An application encrypts a data key with `POST /v1/<mount>/encrypt/<key>` and a body such as
`{"plaintext": "<base64>"}`, on a Transit mount.

1. **HTTPS, path, token and mount** are handled as for a KV read. The mount is resolved by longest prefix among the
   token's own mounts, and a mount of type `Transit` hands the request to the Transit engine.
2. **Permission.** The gateway checks `Encrypt`, reads the key document of the key in that namespace and mount, and
   verifies its MAC. A key that does not exist is created at this point only if the token also has `Create`; otherwise the
   request fails.
3. **Version.** It picks the latest version, or the one the request names if it is allowed by `min_encryption_version`.
4. **Key.** If the key cache holds that version, and the key document still lists it with the same material MAC, the
   cached key is used. Otherwise the gateway reads the material record, unwraps its data key with the KEK (one KMS
   `Decrypt` or Key Vault `UnwrapKey` call), decrypts the key and caches it.
5. **Encryption.** AES-256-GCM in the gateway process, with a fresh random nonce.
6. **Response.** `{"data": {"ciphertext": "vault:v<N>:...", "key_version": <N>}}`, `Cache-Control: no-store`. The plaintext
   and the key copies made for the request are zeroed. One audit event is written; it names the mount, the endpoint and
   the key, never the data.
