# Operations

This page covers running a configured gateway: probes, metrics, audit and logs, rate limiting, configuration reload,
backups, consistency checks, recovery, key lifecycle and upgrades. For the settings themselves see
[configuration.md](configuration.md); for the commands see [cli.md](cli.md).

## Health endpoints

| Endpoint | Answers | Body |
|---|---|---|
| `GET /health/live` | 200 while the process serves requests | `{"status":"Healthy"}` |
| `GET /health/ready` | 200 when every check is healthy; 503 otherwise, and before the first check run has finished | the last check result |

Both responses carry `Cache-Control: no-store`. They need no token, are not rate limited and are not audited.

The readiness body names its checks opaquely and gives only Healthy or Unhealthy:

```json
{"status":"Healthy","checked":"<timestamp>","checks":[{"name":"namespace-1","status":"Healthy"},{"name":"backend-1","status":"Healthy"}]}
```

Before the first run the status is `Unknown` and `checked` is null. The real component behind `namespace-N` or
`backend-N`, and any problem details, are written to the log when a check changes state (events 5201 and 5202).

### What readiness checks

A background task runs the checks every `Health:Interval` (default 30 seconds, allowed 5 seconds to 1 hour) and the
endpoint serves the last result, so a probe never causes a cloud call. Each check has a 15-second timeout.

- **Namespaces:** the metadata store answers and the namespace root key unwraps with the KEK. This costs one KEK call
  per namespace per run. A namespace that has no root key yet is ready; its key is created on first use. A root key
  that does not match a pinned `RootKeyCheck` makes the namespace Unhealthy.
- **Backends:** every material store and key protector that supports a health check is reachable. A backend reported
  as Unsafe (for example a KEK that could be deleted) still counts as Healthy in the response, because it still serves;
  the log records `Unsafe`.

### Where the endpoints are served

- On the Vault endpoint (HTTPS), when the Vault API is enabled.
- On an extra plain-HTTP endpoint when `Health:Url` is set, for example `http://0.0.0.0:8201`. It must use a different
  port from the Vault API. It serves only `/health/*`; every other path, including the whole Vault API, gets 404. Bind
  it to a network that only the orchestrator reaches.

If the Vault API is disabled and `Health:Url` is not set, the endpoints are not served and the gateway logs
`The health endpoints are not served: the Vault API is disabled and Health:Url is not set.`

The container image has no shell and no `HEALTHCHECK`; let the orchestrator probe `/health/live` and `/health/ready`.

## Metrics

Metrics use the .NET `Meter` named `KeysGateway`. There is no built-in exporter. Read them with
`dotnet-counters monitor --counters KeysGateway`, or with an OpenTelemetry exporter in a hosting application.

| Name | Type | Unit | Tags | Meaning |
|---|---|---|---|---|
| `keysgateway.requests` | counter | `{request}` | `protocol`, `operation`, `outcome` | KMIP batch items and Vault HTTP requests |
| `keysgateway.request.duration` | histogram | s | `protocol`, `operation`, `outcome` | processing time, without network I/O |
| `keysgateway.kmip.connections.active` | up-down counter | `{connection}` | none | open KMIP TLS connections |
| `keysgateway.tls.rejected` | counter | `{connection}` | `protocol`, `reason` (`handshake`, `cipher`, `limit`) | TLS connections refused or dropped |
| `keysgateway.ratelimit.rejected` | counter | `{request}` | `protocol` | requests refused by the rate limit |

- `protocol` is `kmip` or `vault`.
- `operation` is the KMIP operation name, or a fixed Vault class such as `kv-data-read`, `kv-data-write`, `kv-list`,
  `kv-metadata-read`, `sys-mounts`, `sys-health` or `token-lookup-self`.
- `outcome` is one of `success`, `denied`, `not_found`, `rejected`, `rate_limited`, `unavailable`, `error`.

Tags never contain names, identifiers, paths or principals.

Useful signals: a rise of `outcome=denied` (misconfigured or unknown clients), `outcome=unavailable` or `error` (backend
problems), `keysgateway.tls.rejected` with `reason=handshake` (untrusted or expired client certificates) and
`keysgateway.ratelimit.rejected`.

## Audit events

Audit events go to the log category `KeysGateway.Audit` with event ID 9001, at Information level:

```text
audit protocol=<kmip|vault> principal=<rule-or-token-name> remote=<address> namespace=<ns> operation=<op> target=<target> outcome=<outcome> detail=<result>
```

| Field | KMIP | Vault |
|---|---|---|
| `principal` | client rule name, or `(unmatched certificate)` | token name, or `(unauthenticated)` |
| `operation` | KMIP operation | operation class, as in the metrics |
| `target` | the object's unique identifier (requested, or returned by Register and Create) | mount and secret path |
| `detail` | `Success` or the KMIP result reason | the HTTP status |

- KMIP: one event per batch item. A refused message (unmatched certificate, failed header credential, rate limit) gets
  one event for the whole message, with the operations and the item count.
- Vault: one event per request, except the unauthenticated status endpoints (`sys/health`, `sys/seal-status`,
  `sys/leader`).
- Events never contain key material, secret values, tokens or credentials. KMIP object names are not used as targets.

Route the category with the standard .NET logging configuration, for example
`"Logging": { "LogLevel": { "KeysGateway.Audit": "Information" } }`, and ship the log to your audit system. Do not set
the level of this category above Information, or the events are dropped.

## Logs and event IDs

The gateway writes no tokens, peppers, keys or secret values to its log. Under systemd (`Type=notify`) or the Windows
service manager it integrates with the service manager's logging.

Each project has its own range of event IDs. A test checks that every log message uses an ID from its project's range,
and that no two messages share an ID:

| Range | Project | Messages |
|---|---|---|
| 1000–1999 | `KeysGateway.Core` | objects, namespaces, KV, metadata rebuild |
| 2000–3999 | `KeysGateway.Kmip` | KMIP operations (2xxx) and connections (3xxx) |
| 4000–4999 | `KeysGateway.Vault` | Vault API |
| 5000–6999 | `KeysGateway.Server` | reconciler, backup, readiness, start-up (5xxx); configuration reload (6xxx) |
| 7000–7099 | `KeysGateway.Abstractions` | none yet |
| 7100–7199 | `KeysGateway.Storage.Sql` | none yet |
| 7200–7299 | `KeysGateway.Storage.Sqlite` | none yet |
| 8000–8099 | `KeysGateway.Backends.Aws` | none yet |
| 8100–8199 | `KeysGateway.Backends.Azure` | none yet |
| 9000–9099 | `KeysGateway.Core` | audit (9001) |

The events logged today:

| Event | Level | Message (start) | What to do |
|---|---|---|---|
| 1001 | Information | `Registered object {ObjectId} ...` | none |
| 1002 | Information | `Material of object {ObjectId} in namespace {Namespace} read by {Principal}` | none |
| 1003 | Information | `Object {ObjectId} in namespace {Namespace}: {Action} by {Principal}` | lifecycle change |
| 1004 | Warning | `Retiring the material of destroyed object ... is deferred: backend unavailable` | the reconciler retries |
| 1011 | Information | `Created namespace root key for {Namespace} ...` | pin the root key (below) |
| 1010 | Warning | `The root key of namespace {Namespace} is not pinned. ... set RootKeyCheck of this namespace to {CheckValue}` | pin the root key |
| 1101, 1102 | Information | `KV read ...`, `KV write ...` | none |
| 1103 | Warning | `KV metadata deleted in {Mount} by {Principal}` | expected only for deliberate deletions |
| 1104 | Warning | `KV material cleanup in {Mount} deferred: {Reason}` | the reconciler retries |
| 1201–1205 | Warning, Information | metadata rebuild steps | written by `admin rebuild-metadata` |
| 2002 | Warning | `Denied {Count} batch items from unknown client {Remote}` | add or fix a client rule |
| 2003 | Information | `KMIP {Operation} by {Principal} failed: {Reason}` | client-side error |
| 2004 | Error | `KMIP {Operation} failed: backend unavailable` | check the material store and KEK |
| 2006 | Warning | `KMIP header credential of {Principal} from {Remote} refused: {Reason}` | check the client's username and password |
| 2007 | Warning | `KMIP request of {Principal} from {Remote} refused: rate limit exceeded` | see rate limiting |
| 3001 | Information | `KMIP listener on {Endpoint}` | start-up |
| 3002 | Information | `KMIP connection from {Remote} as {Principal} over {Protocol}` | `(no matching client rule)` means an unmapped certificate |
| 3003 | Warning | `KMIP TLS handshake from {Remote} failed: {Reason}` | untrusted, expired or wrong-purpose client certificate |
| 3007 | Warning | `KMIP connection from {Remote} refused: connection limit reached` | raise `Kmip:MaxConnections` or find the client |
| 3008 | Information | `KMIP access settings reloaded: ...` | reload applied |
| 3009 | Warning | `KMIP connection from {Remote} dropped: cipher suite {Suite} is not allowed by the TLS policy` | client cipher configuration |
| 3010 | Error | `KMIP connection from {Remote} failed unexpectedly: ...` | report it |
| 3011 | Information | `KMIP connection from {Remote} re-matched after a reload: now {Principal}` | none |
| 3012 | Warning | `KMIP connection from {Remote} closed: the client certificate has expired` | renew the client certificate |
| 4001 | Warning | `Vault request from {Remote} denied: invalid or missing token` | check the client's token |
| 4010 | Warning | `Vault request of {Principal} from {Remote} refused: rate limit exceeded` | see rate limiting |
| 4012 | Error | `Vault request failed unexpectedly: {ExceptionType}` | report it |
| 5001–5004 | Information, Warning | `Reconciler ...` | see the reconciler |
| 5101 | Information | `Material database backed up to {File}` | none |
| 5102 | Error | `Backup of the material database {Database} FAILED ({Error}); it holds the only copy of the keys` | fix at once |
| 5201, 5202 | Information, Error | `Readiness check {Check} ({Component}) ...` | see readiness |
| 5301 | Warning | `KeysGateway:Localization:Culture: ...; the messages are in English.` | fix `Localization:Culture` |
| 5302 | Warning | `{Warning}`: a start-up warning of the configuration (new empty SQLite database, plaintext cache on, unsafe or unreachable backend) | read the warning |
| 5303 | Warning | `The health endpoints are not served: the Vault API is disabled and Health:Url is not set.` | set `Health:Url` or disable `Health` |
| 6001 | Information | `Configuration reloaded: ...` | reload applied |
| 6002 | Error | `The changed configuration is invalid and was not applied; the running settings stay: {Problems}` | fix the configuration |
| 6003 | Warning | `The configuration changed in settings that need a restart ...` | restart when convenient |

Start-up warnings are logged as plain warnings, for example `Created a new, empty SQLite database for ...` in Production
mode, `Backend currently unreachable: ...`, and the plaintext cache warning.

## Rate limiting

Each KMIP client rule and each Vault token has its own token bucket; KMIP and Vault use separate buckets.
Unauthenticated requests (an unmatched certificate, a missing or unknown token) are bucketed by remote address.

| Setting | Default | Meaning |
|---|---|---|
| `RateLimit:PermitsPerSecond` | 50 | sustained requests per second per principal; 0 disables the limit |
| `RateLimit:Burst` | 100 | requests that may arrive at once; must be at least `PermitsPerSecond` |

- A KMIP request takes one permit per batch item. The limit is checked before the header credential, which also slows
  password guessing. Every item of a refused request gets General Failure, `Rate limit exceeded; retry later.`
- A refused Vault request gets 429 with `Retry-After: 1` and `request path "<path>": rate limit quota exceeded`.
- Health endpoints and the Vault status endpoints are not limited.
- Requests over the limit are refused at once, never queued. pg_tde does not retry, so size the limit for start-up
  bursts (many PostgreSQL processes fetching keys at once).
- Changing the limit needs a restart.

## Configuration reload

These settings change without a restart:

| Area | Settings |
|---|---|
| KMIP | `CertificatePath`, `CertificateKeyPath` (the server certificate), `TrustedClientCaPaths`, `RevocationMode`, `ClientRules`, `CredentialPepperEnvironmentVariable`, `CredentialPepperFile` |
| Vault | `CertificatePath`, `CertificateKeyPath` (when the Vault API runs on HTTPS), `Tokens` |

Triggers:

- A configuration reload, for example saving an edited `appsettings.json`.
- A certificate, key or CA file replaced in place. These files are polled every 30 seconds by their last-write time.

The gateway waits one second for a burst of writes to settle, then builds the new settings and validates them exactly
as at start-up. If anything is wrong, nothing is applied, the running settings stay, and event 6002 lists the problems.
Otherwise the new settings are swapped in (events 6001 and 3008):

- New TLS handshakes use the new certificates. Replaced certificates are kept for at least a minute, then released.
- Open KMIP connections re-match their client rule from their next request (event 3011). A client whose rule was
  removed is denied from then on.
- Vault requests use the new token list at once.

Everything else needs a restart: the mode, stores, backends, namespaces (including `RootKeyCheck`, `AllowDestroy` and
`DestroyPolicy`), mounts, listen addresses and ports, `RateLimit`, `Health`, `Cache` and `ReconcileInterval`. When one
of these changes in the file, the gateway logs event 6003 and keeps running with the old values. Environment variables
(the token pepper, the development key) are read from the process environment, so changing them needs a restart.

To rotate a Vault token without downtime: create a new token, add its hash next to the old one, move the client to the
new token, then remove the old hash.

## Backups

What to back up depends on the stores:

| Store | How |
|---|---|
| SQLite metadata store | `admin backup`, on your own schedule (cron, systemd timer) |
| SQLite material store (`SqliteMaterial`) | scheduled by the gateway, and `admin backup` |
| AWS Secrets Manager, Azure Key Vault material | the cloud service's own backup and replication; not backed up by the gateway |
| Configuration | your configuration management; it holds the token hashes, client rules and `RootKeyCheck` values |

Also keep the token pepper and, for the development protector, the development key, in a secret store. Losing the
pepper invalidates every token hash and credential hash.

### Scheduled SQLite material backups

A `SqliteMaterial` store holds the only copy of the key material, so the gateway backs it up itself:

| Setting | Default | Notes |
|---|---|---|
| `BackupDirectory` | none | required in Production; must not be the database's own directory; each backend needs its own |
| `BackupInterval` | 1 hour | at least one minute |
| `BackupRetention` | 48 | at least 1 |

The first backup runs at start-up, then one per interval; each backend has its own `BackupInterval`. Each run first
removes records whose deletion window has passed, then writes `material-<backend>-<yyyyMMddTHHmmssZ>.db` with the SQLite
online backup API, then deletes this backend's oldest scheduled files beyond the retention count. Other files in the
directory are never deleted. On Linux, new files are created owner-only (0600, directories 0700).

Each success logs event 5101. Each failure logs event 5102 as an error. Alert on 5102, and copy the backup directory to
another machine; a backup on the same disk does not survive the loss of that disk.

### On-demand backups

`admin backup --out <directory>` writes one file per SQLite metadata store (`admin-metadata-<name>-<stamp>.db`) and per
SQLite material store (`admin-material-<backend>-<stamp>.db`), using the online backup API, so it can run while the
gateway runs. File names carry a UTC timestamp; a metadata backup refuses to overwrite an existing file.

### Restore

1. Stop the gateway.
2. Delete the database's `-wal` and `-shm` files.
3. Copy the backup file over the database file.
4. Run `admin check --deep` (see below), then start the gateway.

Restore metadata and material backups from the same point in time where possible, and use `admin check` to see whether
they match.

## Consistency check

`admin check` verifies, for each namespace (or those given with `--namespace`):

- the namespace root key unwraps, and matches `RootKeyCheck` if it is pinned;
- the MAC of every metadata document, and that each document sits under the key its content implies;
- the stored index fields against the documents;
- that every name has an index entry, no name is held by two live objects, and no name entry points at nothing;
- that every live object and KV version has its material record, not destroyed or pending deletion;
- with `--deep`, that every live material record decrypts and matches its MAC. This costs one KEK call per record.

Findings never contain key material, secret values or names. The check only reads.

| Code | Severity | Meaning |
|---|---|---|
| `ROOT_KEY_UNUSABLE` | error | the root key does not unwrap, is malformed, or does not match `RootKeyCheck`; nothing else is checked |
| `ROOT_KEY_MISSING` | error | the namespace has metadata but no root key document |
| `DOCUMENT_INTEGRITY` | error | a metadata document failed its MAC |
| `KEY_MISMATCH` | error | a document sits under the wrong key |
| `INDEX_MISMATCH` | error | stored index fields differ from the document; Locate or LIST may be wrong |
| `NAME_INDEX_MISSING`, `NAME_DANGLING`, `NAME_GENERATIONS`, `DUPLICATE_NAME` | error | name index problems |
| `MATERIAL_POINTER` | error | an object or KV version has no valid material pointer |
| `MATERIAL_MISSING` | error | a live object's material record is missing |
| `MATERIAL_DELETED` | error | a live object's material record is destroyed or scheduled for deletion |
| `MATERIAL_INTEGRITY` | error | `--deep`: a record does not decrypt or does not match |
| `KV_VERSIONS` | error | a KV container has duplicate or impossible versions |
| `MATERIAL_ORPHANED` | warning | a material record that no metadata refers to, for example from an interrupted request |
| `UNKNOWN_KEY` | warning | a metadata key that no gateway component writes |
| `EMPTY` | info | the namespace has no metadata yet |

Exit codes: 0 clean, 1 errors found, 2 usage or configuration error, 3 warnings only. Run it after restores, upgrades
and rebuilds, and regularly from a scheduler. It can run while the gateway runs.

## Pinning the root key

Each namespace has a root key, wrapped by the backend's KEK and stored in the metadata store. Pinning its check value
in the configuration lets the gateway detect a replaced root key document.

1. Start the gateway and let a client make its first request in the namespace. The root key is created on first use,
   not at start-up.
2. Find the check value (32 lowercase hexadecimal characters). Either:
   - the warning event 1010: `The root key of namespace <ns> is not pinned. To detect a replaced root key document, set
     RootKeyCheck of this namespace to <check-value>` (logged once per process while unpinned); or
   - `admin check`, which prints `root key check value <check-value> (not pinned: set it as RootKeyCheck of this
     namespace)`.
3. Set `Namespaces:<ns>:RootKeyCheck` to that value and restart the gateway. `admin check` then prints `(pinned)`.

Once pinned, a root key document that does not match makes the namespace refuse requests and fail readiness. A missing
document is refused too, instead of a new root key being created. A malformed value stops start-up. See
[security.md](security.md) for the reasoning.

## Metadata rebuild

`admin rebuild-metadata` is the last resort after the metadata store is lost and no usable backup exists. It
re-creates one namespace's metadata from the material records, into a new SQLite file.

What you get back: each object with its original identifier, its creation-time state, names and groups, marked
Recovered; each KV secret with its versions. What is lost: every later change (activation, revocation, attribute and
name changes), soft deletions, KV settings (`max_versions`, `cas_required` and custom metadata return to defaults).
Destroyed and pending-deletion records are skipped and never come back. If two objects claim one name, the newest gets
it. The rebuild creates a new root key.

Procedure:

1. Stop every gateway instance that uses the namespace.
2. Move the damaged metadata file aside, if there is one.
3. Run the rebuild. It needs the same configuration and environment as the gateway (KEK access, pepper). Point the
   configured metadata store at a scratch path so the gateway configuration does not open the damaged file, and choose a
   new target file:

   ```sh
   KeysGateway.Server admin rebuild-metadata --namespace <ns> --target <new-meta.db> \
     --KeysGateway:MetadataStores:<store>:Path <scratch.db>
   ```

   It lists the material store until two listing passes agree: `--listing-delay` sets the wait between passes
   (default 30 seconds), `--passes` the most passes it makes (default 5).
4. Read the output and the report (default `<new-meta.db>.rebuild-report.json`). Exit code 3 means some records failed
   verification or name conflicts were resolved; look at those entries. The report lists names and paths, so store it
   like the metadata.
5. Copy the new check value from the line `The rebuild created a new namespace root key. Its check value is
   <check-value>: set it as Namespaces:<ns>:RootKeyCheck.` The old pin no longer matches.
6. Verify the new file with the new pin:

   ```sh
   KeysGateway.Server admin check --deep --namespace <ns> \
     --KeysGateway:MetadataStores:<store>:Path <new-meta.db> \
     --KeysGateway:Namespaces:<ns>:RootKeyCheck <check-value>
   ```

7. In the configuration, set `MetadataStores:<store>:Path` to the new file and `Namespaces:<ns>:RootKeyCheck` to the new
   value. Start the gateway and check readiness.

The target must be a new or empty file and must not be a configured metadata store. Each run rebuilds one namespace
into one file.

## Key rotation from the client side

The gateway does not rotate client keys. pg_tde rotates its principal key by creating a key under a new name and making
it current (see [clients.md](clients.md#key-rotation)). With KMIP that is a new Register; with Vault a new KV path. The
old key stays on the gateway. On a `WriteOnce` mount, no key can be overwritten.

Keep old keys until you are sure nothing needs them. The gateway cannot tell whether a database, replica or backup still
refers to a key.

## Destroy and the reconciler

Destroy is off by default. It needs both the `Destroy` permission on the client rule or token and `AllowDestroy: true`
on the namespace.

For a KMIP object:

- Destroy works on Pre-Active, Deactivated and Compromised objects. An Active object must be revoked first.
- At once: the state becomes Destroyed, Get is refused, and the metadata stays as a tombstone. Locate no longer returns
  the object, and its name can be used again. The material record is tagged destroyed, and no material store returns a
  record tagged destroyed.
- Later: the backend deletion, as set by `Namespaces:<ns>:DestroyPolicy`:

| `Mode` | Backend deletion |
|---|---|
| `Grace` (default) | after `Days` days (default 30), with the backend recovery window `BackendRecoveryDays` (default 7, clamped by the backend) |
| `Immediate` | at once, with the backend recovery window |
| `Purge` | at once, with no recovery |

The reconciler runs in every instance every `ReconcileInterval` (default 5 minutes). In each namespace it abandons
interrupted registrations and removes their orphaned material, and it advances the material retirement of destroyed
objects and destroyed KV versions; if the backend was unavailable at destroy time, it retries. The work is idempotent.
Logs: 5001 (`Reconciler abandoned ...`), 5003 and 5004 (`Reconciler advanced the material retirement ...` of objects
and of KV versions), 5002 (`Reconciler failed in namespace ...`).

On AWS, tagging a record destroyed needs the `secretsmanager:UpdateSecretVersionStage` permission.

For Vault, destroying versions and deleting metadata need the same permission and `AllowDestroy`. Soft delete and
undelete need only `Lifecycle`.

## Upgrading

1. Read the release notes for changed settings.
2. Run `admin backup --out <directory>` and keep the files.
3. Stop the gateway.
4. Replace the binaries or the container image. Keep the configuration, the data volume and the environment.
5. Start the gateway. When an existing SQLite metadata database needs a newer schema, the gateway first writes a backup
   next to it, `<database>.pre-schema-v<N>-<timestamp>.bak`, then upgrades it. A new database gets no backup.
6. Check `/health/ready`, look for warnings in the log, and run `admin check`.

In Production mode, a start-up warning `Created a new, empty SQLite database for ...` means the gateway did not find an
existing database at the configured path. Stop it and check the volume and the path before clients create new keys.
