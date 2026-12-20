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
endpoint serves the last result, so a probe never causes a cloud call. Each check has a 15-second timeout. The task
runs even when the endpoints are not served or `Health:Enabled` is `false`: the protector checks also stop local Azure
RSA wraps with an unusable KEK and pick up a rotated KEK.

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
`The health endpoints are not served: the Vault API is disabled and Health:Url is not set. The readiness checks still run.`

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
  `kv-metadata-read`, `sys-mounts`, `sys-health`, `token-lookup-self` or `token-renew-self`. Transit requests have
  the classes `transit-key-create`, `transit-key-read`, `transit-key-list`, `transit-key-config`, `transit-key-rotate`,
  `transit-key-delete`, `transit-encrypt`, `transit-decrypt`, `transit-rewrap`, `transit-datakey`, and
  `transit-unknown` for paths the gateway does not serve.
- `outcome` is one of `success`, `denied`, `not_found`, `rejected`, `rate_limited`, `unavailable`, `error`, and for the
  Vault API `cancelled` (the client went away before the answer; the request may or may not have taken effect). A
  client that goes away once the request is done and its answer is being sent (a decrypt whose plaintext was sent) is
  recorded with the request's own outcome.

Tags never contain names, identifiers, paths or principals.

Useful signals: a rise of `outcome=denied` (misconfigured or unknown clients), `outcome=unavailable` or `error` (backend
problems), `keysgateway.tls.rejected` with `reason=handshake` (untrusted or expired client certificates) and
`keysgateway.ratelimit.rejected`.

## Audit events

Audit events go to the log category `KeysGateway.Audit` with event ID 9001, at Information level:

```text
audit outcome=<outcome> detail=<result> protocol=<kmip|vault> principal=<rule-or-token-name> remote=<address> namespace=<ns> operation=<op> target=<target>
```

The fields are always in this order, and the target, the only value a client chooses freely, comes last. A value made
only of visible ASCII characters other than `"`, `\` and `=` is written as it is; any other value is written in double
quotes, with `"` and `\` escaped by a backslash and every other character outside visible ASCII as `\xNN` or `\uNNNN`
(for example `target="secret/data/my key"`). A value longer than 256 characters is cut to 200, followed by its length
and a short SHA-256 (`...(length 3021, sha256 0123456789abcdef)`), inside the quotes. So a client cannot add fields,
break the line or push the outcome out of a size-limited syslog message.

| Field | KMIP | Vault |
|---|---|---|
| `principal` | client rule name, or `(unmatched certificate)` | token name, or `(unauthenticated)` |
| `operation` | KMIP operation | operation class, as in the metrics |
| `target` | the object's unique identifier (requested, or returned by Register and Create); `"(not an object identifier)"` when the request names something that is not a gateway identifier | mount and secret path; for Transit, mount, endpoint and key name (`transit/encrypt/orders`) |
| `detail` | `Success` or the KMIP result reason | the HTTP status; for a Transit encrypt or decrypt batch, the status and the item counts (`"207 items=10 failed=3"`), and the outcome is `success` when any item succeeded, whatever status the client asked for with `partial_failure_response_code` |

- KMIP: one event per batch item. A refused message (unmatched certificate, failed header credential, rate limit) gets
  one event for the whole message, with the operations and the item count.
- Vault: one event per request, except the unauthenticated status endpoints (`sys/health`, `sys/seal-status`,
  `sys/leader`). Requests refused without a valid token, and rate-limited requests, are recorded once per client
  address (or token) and outcome in 10 seconds; the next recorded event of that client carries the number left out in
  its detail, for example `detail="403 suppressed=57"`. If that client sends nothing more, the number is recorded in
  an event of its own (`detail="suppressed=57"`, empty target) once the 10 seconds are over, with the next request of
  any client. Beyond 100 clients in 10 seconds, or 10,000 tracked clients, further clients share one event, which shows
  `(many clients)` as principal and remote; its count is recorded in an event of its own. A client counted there gets
  an event of its own when it is refused again in a later 10 seconds (up to 10 such clients per 10 seconds). Warnings 4001 and 4010 are
  limited the same way. So a client without a token cannot fill and rotate the log. Requests with an invalid path are
  rate limited like any other request without a token.
- Events never contain key material, secret values, tokens or credentials. KMIP object names are not used as targets.

Route the category with the standard .NET logging configuration, for example
`"Logging": { "LogLevel": { "KeysGateway.Audit": "Information" } }`, and ship the log to your audit system. Do not set
the level of this category above Information, or the events are dropped.

## Logs and event IDs

The gateway writes no tokens, peppers, keys or secret values to its log. Under systemd (`Type=notify`) or the Windows
service manager it integrates with the service manager's logging.

Where the log goes:

- **Console:** always. Under systemd, the console output is written to the journal (`journalctl -u keysgateway`).
- **Windows Event Log:** on Windows, warnings and errors go to the Application log under the source `KeysGateway`
  (`Logging:EventLog:SourceName`). The installer registers the source. An XCOPY installation registers it once as an
  administrator (see [`Logging:EventLog`](configuration.md#loggingeventlog)); until then the Event Log gets nothing.
- **Log file:** when `Logging:File:Path` is set, a file rolled over at a size limit
  ([`Logging:File`](configuration.md#loggingfile)). A Windows service has no console, so the file is where its
  Information events, the audit trail included, go.
- **Syslog:** when `Logging:Syslog:Enabled` is true ([`Logging:Syslog`](configuration.md#loggingsyslog)).

Each output has its own level filters under `Logging:<Output>:LogLevel` (`Console`, `EventLog`, `File`, `Syslog`).

The `admin` commands write to the server's outputs, from the same configuration, except the log file: the console
(standard error), syslog and the Event Log. What they hold when the command ends is written before it exits. The log
file is the gateway's alone: it keeps the file open while it runs, and a second writer (an `admin backup` run while the
gateway runs, perhaps as another user) could write into it at its own offset, roll it over under the gateway, or leave
a file the service cannot open. Each command logs its start (event 5380) and its outcome with the exit code (5381) at
Information, so a backup or a rebuild leaves a trace at the default level; on a Windows machine without syslog, raise
`Logging:EventLog:LogLevel` to Information to see them in the Event Log, or keep the console output.

Each project has its own range of event IDs. A test checks that every log message uses an ID from its project's range,
and that no two messages share an ID:

| Range | Project | Messages |
|---|---|---|
| 1000–1999 | `KeysGateway.Core` | objects, namespaces, KV, Transit, metadata rebuild |
| 2000–3999 | `KeysGateway.Kmip` | KMIP operations (2xxx) and connections (3xxx) |
| 4000–4999 | `KeysGateway.Vault` | Vault API |
| 5000–6999 | `KeysGateway.Server` | reconciler, backup, readiness, start-up (5xxx); configuration reload (6xxx) |
| 7000–7099 | `KeysGateway.Abstractions` | none yet |
| 7100–7199 | `KeysGateway.Storage.Sql` | schema, SQL operations |
| 7200–7299 | `KeysGateway.Storage.Sqlite` | database open, backup, material store |
| 7300–7399 | `KeysGateway.Licensing` | license key check |
| 8000–8099 | `KeysGateway.Backends.Aws` | Secrets Manager and KMS calls |
| 8100–8199 | `KeysGateway.Backends.Azure` | Key Vault calls, credential |
| 9000–9099 | `KeysGateway.Core` | audit (9001) |

The events logged today:

| Event | Level | Message (start) | What to do |
|---|---|---|---|
| 1001 | Information | `Registered object {ObjectId} ...` | none |
| 1002 | Information | `Material of object {ObjectId} in namespace {Namespace} read by {Principal}` | none |
| 1003 | Information | `Object {ObjectId} in namespace {Namespace}: {Action} by {Principal}` | lifecycle change |
| 1004 | Warning | `Retiring the material of destroyed object ... is deferred: backend unavailable` | the reconciler retries |
| 1008 | Warning | `Retiring the material of destroyed object {ObjectId} ... was refused by the material store ({Reason}) ...` | the backend refused a step while the material still exists (an AWS secret already scheduled for deletion, a disabled Azure secret); the reconciler retries; check the record in the backend. Logged once per object and process; later refusals are Debug event 1372 |
| 1005 | Warning | `Object {ObjectId} in namespace {Namespace} is listed in the metadata index as {IndexStatus}, but its verified document says ...` | someone changed the metadata index outside the gateway: check who can write to the metadata store; the object was left unchanged |
| 1006 | Warning | `Reconciler in namespace {Namespace} skipped the object document {Key}: it failed verification` | the document is corrupt or was changed outside the gateway; restore it from a backup |
| 1007 | Warning | `Material record {RecordId} of the abandoned object {ObjectId} ... could not be deleted` | the material store was unavailable; delete the record from the material store when the backend is back |
| 1390 | Warning | `Material record {RecordId} of the abandoned object {ObjectId} ... was not deleted: the material store refused ({Reason})` | the record still exists; remove the cause the store names (for example replica regions) and delete the record from the material store |
| 1011 | Information | `Created namespace root key for {Namespace} ...` | pin the root key (below) |
| 1010 | Warning | `The root key of namespace {Namespace} is not pinned. ... set RootKeyCheck of this namespace to {CheckValue}` | pin the root key |
| 1101, 1102 | Information | `KV read ...`, `KV write ...` | none |
| 1103 | Warning | `KV metadata deleted in {Mount} by {Principal}` | expected only for deliberate deletions |
| 1104 | Warning | `KV material cleanup in {Mount} deferred: {Reason}` | the reconciler retries |
| 1510, 1511 | Information | `Transit key {Key} created in {Mount} ...`, `Transit key {Key} in {Mount} rotated to version {Version} ...` | none |
| 1512 | Information | `Transit key {Key} in {Mount} configured by {Principal}: {Changes}` | none; lists each changed setting as old -> new |
| 1513 | Warning | `Transit material cleanup in {Mount} deferred: {Reason}` | an unused key version record from a lost race or a failed write could not be purged; it is tagged as destroyed (event 1610) and the reconciler retries; no key is affected |
| 1608 | Warning | `KV write in {Mount}: writing the secret's version list failed ({Error}); material record {RecordId} of the new version {Version}: {Outcome}` | the metadata store failed during a KV write. `unreferenced`: the write can no longer take effect, the new record is purged (event 1148) and the client can retry. `referenced`: the version was written although the client got an error. `committed`: the secret did not exist yet, and the gateway wrote the version list itself; the version exists although the client got an error. `unknown`: the record stays and the reconciler checks it again (event 1612) |
| 1606 | Warning | `Transit {Operation} {Mount}/{Key}: writing the key document failed ({Error}); material record {RecordId} of the new version {Version}: {Outcome}` | the metadata store failed during a create or rotate. `unreferenced`: the write can no longer take effect, the new record is purged (event 1532) and the client can retry. `referenced`: the version was committed although the client got an error. `committed`: the key did not exist yet, and the gateway wrote the key document itself; the key exists although the client got an error. `unknown`: the record stays and the reconciler checks it again (event 1612) |
| 1611 | Warning | `{Engine} {Mount}: material record {RecordId} could be neither purged nor tagged as destroyed ({Error}) ...` | the material store failed. The reconciler retries while the gateway runs. If the gateway stops first, the record stays untagged: `admin check` reports it as `MATERIAL_ORPHANED`, and a metadata rebuild could restore it; delete it in the material store |
| 1613 | Warning | `{Engine} {Mount}: {Capacity} material records already wait for the reconciler; record {RecordId} is not tracked ...` | many writes failed while the stores were unavailable. The record is tagged as destroyed when possible (event 1610), and the daily sweep deletes it (event 1617); otherwise delete it in the material store once `admin check` reports it as `MATERIAL_ORPHANED` |
| 1617 | Information | `Material record {RecordId} in namespace {Namespace} was left by a failed write, is tagged as destroyed and is referenced by nothing; its deletion was requested ({Mode})` | none; the daily leftover sweep of the reconciler handed the record to the destroy policy (`purge` or `window-<days>`) |
| 1618 | Warning | `Leftover sweep of {Namespace} skipped: the consistency check of the namespace found {Errors} errors ...` | run `admin check` and fix the errors; the sweep deletes nothing while a document could not be read. It is tried again after an hour, so an error that was only temporary (a listing that lagged, a destroy during the check) clears by itself |
| 1619 | Warning | `Deletion of the leftover material record {RecordId} in namespace {Namespace} failed ({Error}) ...` | the material store failed; the next sweep (a day later, or after a restart) retries |
| 1605 | Warning | `Rebuild of {Namespace}: Transit key {Mount}/{Key} has {Versions} versions, and its {Setting} is back at 1 ...` | written by `admin rebuild-metadata`; set `min_decryption_version` of the key again if it was raised (see [Metadata rebuild](#metadata-rebuild)) |
| 1590 | Information | `Transit key {Key} deleted in {Mount} by {Principal}: ...` | expected only for deliberate deletions; ciphertext under the key can no longer be decrypted |
| 1592 | Warning | `Transit material retirement in {Mount} deferred: {Reason}` | the reconciler retries |
| 1598 | Information | `Rebuild of {Namespace}: recovered Transit key {Key} in mount {Mount} ...` | written by `admin rebuild-metadata`; the key has default settings, set them again |
| 1201–1205 | Warning, Information | metadata rebuild steps | written by `admin rebuild-metadata` |
| 1370 | Warning | `Rebuild of {Namespace}: {Subject} has {Count} competing material records ({Candidates}); record {Chosen} was taken by rule {Rule} ...` | `admin rebuild-metadata` chose between records by their contents (see [Metadata rebuild](#metadata-rebuild)); check that the chosen record is the right one |
| 1371 | Warning | `Rebuild of {Namespace}: {Count} choices between competing material records rested on the records' contents alone ...` | review the `Decisions` in the rebuild report |
| 1376 | Warning | `Object {ObjectId} in namespace {Namespace} keeps a name that another object holds too ...` | a concurrent name claim could not be undone; run `admin check` and remove the name from one object |
| 2002 | Warning | `Denied {Count} batch items from unknown client {Remote}` | add or fix a client rule |
| 2003 | Information | `KMIP {Operation} by {Principal} failed: {Reason}` | client-side error |
| 2004 | Error | `KMIP {Operation} failed: backend unavailable ({Reason})` | check the material store and KEK; the reason names the service, the operation and the error code |
| 2006 | Warning | `KMIP header credential of {Principal} from {Remote} refused: {Reason}` | check the client's username and password |
| 2007 | Warning | `KMIP request of {Principal} from {Remote} refused: rate limit exceeded` | see rate limiting |
| 3001 | Information | `KMIP listener on {Endpoint}` | start-up |
| 3002 | Information | `KMIP connection from {Remote} as {Principal} over {Protocol}` | `(no matching client rule)` means an unmapped certificate. A connection without a client certificate (only when the listener is used as a library with `RequireClientCertificate` off; the server always requires one) is logged once per address and 10 seconds, the rest counted in 3134 |
| 3134 | Information | `{Count} more KMIP connections without a client certificate from {Address}` | the connections that 3002 only counted; `(many clients)` for the addresses beyond 100 in 10 seconds |
| 3004 | Information | `KMIP connection from {Remote} timed out` | a client sent nothing, or too slowly; logged once per address and 10 seconds (the rest are counted in 3133), with the phase in Trace event 3124 |
| 3133 | Information | `{Count} more KMIP connections from {Address} timed out` | the timeouts that 3004 only counted; `(many clients)` for the addresses beyond 100 in 10 seconds |
| 3003 | Warning | `KMIP TLS handshake from {Remote} failed: {Reason}` | `authentication failed`: untrusted, expired or wrong-purpose client certificate; `ClientHello larger than 16 KiB or spread over more than 32 KiB of records` or `data that is not a TLS ClientHello`: the connection is closed before the handshake. Logged once per address, reason and 10 seconds; beyond 100 addresses in 10 seconds, once for all further addresses of that reason |
| 3007 | Warning | `KMIP connection from {Remote} refused: connection limit reached` | raise `Kmip:MaxConnections` or find the client. Logged like 3003 |
| 3130 | Warning | `{Count} more KMIP TLS handshakes from {Address} failed: {Reason}` | the failures that 3003 only counted, all for the reason shown; `(many clients)` for the addresses beyond 100 in 10 seconds |
| 3131 | Warning | `{Count} more KMIP connections from {Address} were refused: connection limit reached` | the refusals that 3007 only counted |
| 3006 | Warning | `KMIP framing error from {Remote}: {Error}; connection closed` | the client sent a message that is not valid TTLV; detail in Trace event 3125. A connection without a client certificate is logged once per address and 10 seconds, the rest counted in 3135 |
| 3135 | Warning | `{Count} more KMIP framing errors from {Address}; connections closed` | the framing errors that 3006 only counted; `(many clients)` for the addresses beyond 100 in 10 seconds |
| 3013 | Warning | `KMIP listener could not accept a connection ({Error}) ...` | usually too many open files or no buffer space (raise the limit); the listener keeps running and retries after 500 ms |
| 3008 | Information | `KMIP access settings reloaded: ...` | reload applied |
| 3009 | Warning | `KMIP connection from {Remote} dropped: cipher suite {Suite} is not allowed by the TLS policy` | client cipher configuration |
| 3010 | Error | `KMIP connection from {Remote} failed unexpectedly: ...` | report it |
| 3011 | Information | `KMIP connection from {Remote} re-matched after a reload: now {Principal}` | none |
| 3012 | Warning | `KMIP connection from {Remote} closed: the client certificate has expired` | renew the client certificate |
| 4001 | Warning | `Vault request from {Remote} denied: invalid or missing token` | check the client's token |
| 4010 | Warning | `Vault request of {Principal} from {Remote} refused: rate limit exceeded` | see rate limiting |
| 4126 | Warning | `Connection to the {Listener} endpoint from {Remote} refused: {Reason} (limit {Limit}) ...` | `address-limit`: one address holds `Vault:MaxConnectionsPerAddress` connections; find the client, or raise the limit for a NAT address. `connection-limit`: `Vault:MaxConnections` reached. Logged once per address, reason and 10 seconds; beyond 100 addresses in 10 seconds, once for all further addresses |
| 4127 | Warning | `{Count} more connections to the {Listener} endpoint from {Remote} were refused: {Reason}` | the refusals that 4126 only counted; `(many clients)` for the addresses beyond 100 in 10 seconds |
| 4129 | Warning | `Vault request of {Principal} from {Remote} refused: the token already has {Limit} requests in progress ...` | the client sends more requests at once than `Vault:MaxConcurrentRequestsPerToken`; raise it or slow the client. Logged once per token and 10 seconds |
| 4012 | Error | `Vault request failed unexpectedly: {ExceptionType}` | report it |
| 5001–5005 | Information, Warning | `Reconciler ...` | see the reconciler |
| 5006 | Warning | `Reconciler could not sweep namespace {Namespace} for leftover material records ({Error}); ... the next attempt is in {Retry}` | the leftover sweep failed, usually because listing the material store failed (a missing list permission such as `secretsmanager:ListSecrets`, throttling, a timeout); the other reconciler steps still run, and the sweep retries after an hour. Check the store's permissions and health |
| 5101 | Information | `Material database backed up to {File}` | none |
| 5102 | Error | `Backup of the material database {Database} FAILED ({Error}); it holds the only copy of the keys` | fix at once |
| 5201, 5202 | Information, Error | `Readiness check {Check} ({Component}) ...` | see readiness |
| 5301 | Warning | `KeysGateway:Localization:Culture: ...; the messages are in English.` | fix `Localization:Culture` |
| 5302 | Warning | `{Warning}`: a start-up warning of the configuration (new empty SQLite database, plaintext cache on, unsafe or unreachable backend) | read the warning |
| 5303 | Warning | `The health endpoints are not served: the Vault API is disabled and Health:Url is not set. The readiness checks still run.` | set `Health:Url` or disable `Health` |
| 5304 | Warning | `{Count} start-up log events were dropped ...` | more than 4,096 events before the logging providers started; usually `Trace` for everything |
| 5305 | Warning | `Cannot write the log file {Path} ({Reason}) ...` | the log file is not being written (full disk, permissions); fix it, the gateway retries every 5 seconds |
| 5306 | Information | `Writing the log file {Path} again` | the log file works again; the number of lost messages is in the file |
| 5307 | Warning | `Cannot roll over the log file {Path} ({Reason}) ...` | on Windows, usually a program that holds the file open without delete sharing; writing goes on in the current file |
| 5203 | Error | `A run of the readiness checks failed unexpectedly ({Error}) ...` | a bug or an unusual backend failure; the next run follows on schedule |
| 5380 | Information | `Admin command {Command} started with the options {Options}` (option names only) | an `admin` command started |
| 5381 | Information | `Admin command {Command} finished with exit code {ExitCode} in {ElapsedMs} ms` | its outcome; see the command's exit codes |
| 6001 | Information | `Configuration reloaded: ...` | reload applied |
| 6002 | Error | `The changed configuration is invalid and was not applied; the running settings stay: {Problems}` | fix the configuration |
| 6003 | Warning | `The configuration changed in settings that need a restart ...` | restart when convenient |
| 6030 | Warning | `Configuration reload: {Setting} is left out until the next restart; its namespace {Namespace} is new ...` | a client rule or token for a namespace added in the same edit; it works after the restart, the rest of the edit is applied |
| 6031 | Warning | `Configuration reload: settings that need a restart are invalid and would stop the next start ...` | fix them before the next restart; the reloadable settings were applied |
| 6032 | Warning | `The new configuration disables {Section}; until the restart that stops it, it refuses every client` | restart to stop the endpoint; until then no client or token is accepted on it |
| 6033 | Error | `KeysGateway could not start (exit code {ExitCode}): {Problems}` | the same problems as on standard error; exit code 1 is an invalid configuration to fix, 75 a failure that a restart may fix (a busy or locked database, an I/O error) |
| 6060 | Critical | `KeysGateway could not start ({Reason}, {ExceptionType}): {Detail} The process ends with exit code {ExitCode}.` | the host could not start, for example a listener port in use. Reason `address-in-use` or `address-not-available` (exit code 75: free the port or bring up the address; the service manager restarts the gateway), `access-denied` (exit code 1: a port below 1024 or one the system reserved; change the port or the service's rights), `socket-error`, `io-error` or `unexpected` (exit code 75). Detail names the address for socket and I/O errors only |
| 6061 | Warning | `Stopping the services that started before the failed start failed too ({ExceptionType}) ...` | follows 6060; the exit code stays as reported |
| 6062 | Error | `The background service {Service} ended by cancellation while the gateway was running ...` | a stray cancellation ended a background service; the gateway stops with exit code 70 and the service manager restarts it. Report it with the log |
| 6063 | Information | `KeysGateway stopped while it was starting ({Reason}); the process ends with exit code {ExitCode}.` | `background-service-failed`: a background service, such as the KMIP listener whose port is in use, failed during start-up (exit code 70; the error before it names the service; the service manager restarts the gateway). `stop-requested`: a stop signal arrived during start-up (exit code 0) |
| 6071 | Warning | `A license check failed unexpectedly ({Error}); the license monitor keeps watching` | exception type of a failed license re-check, once per outage (again only after a check has succeeded); the monitor keeps watching and the gateway keeps running |
| 6072 | Warning | `The license check at start-up failed unexpectedly ({Error}); KeysGateway starts anyway` | exception type of a failed start-up license check; the license is not reported until the monitor's next check, and the start-up goes on |
| 7300 | Information | `License key {Path} accepted: licensee {Licensee}, license type {Type}, seats: {Seats}, latest major version: {LatestMajor}, updates until: {UpdatesUntil}, term: {Term}` | the license key in effect, at start-up and after each change of the configuration or the key file; an evaluation license adds `, evaluation license` after the type. The key itself is never logged |
| 7301 | Information | `No license key found. The product may be used only for evaluation or under a non-commercial license` | there is no license key file; expected for a non-commercial or trial installation. The path that was looked at is in the Debug event 7310. With a commercial license, put `license.key` next to `appsettings.json` (or set `KeysGateway:License:KeyFile`) |
| 7302 | Warning | `License key {Path} refused ({Outcome}, detail {Detail}): {Reason}` | the key was read but cannot be used. Outcome `corrupted` (copy error), `unsupported`, `not-genuine`, `withdrawn`, `other-product`, `unknown-type` (a license type KeysGateway does not have), `type-mismatch` (the key is for the other license type than the one required, for example the Public Server key where Internal Server was chosen in the installer), `expired` (names the date) or `version-not-covered` (names the restriction, its value and the value of this build); get a new key from Allied Bits. The detail is the code of the validation library. The gateway keeps running |
| 7303 | Warning | `License key file {Path} cannot be used ({Outcome}, exception type {ExceptionType}): {Reason}` | outcome `unreadable` (permissions, a directory instead of a file, a locked file), `empty` or `too-large`; fix the file |
| 7304 | Warning | `The license has expired and is in its grace period, which ends on {LastDay}` | follows 7300; renew the license before that day |
| 7305 | Warning | `The clock ({LocalDate}) is behind the license issue date or the release date of this build; the license is evaluated as of {EffectiveDate}` | follows 7300; the system clock looks set back: correct it |
| 8120 | Warning | `Key Vault refused to purge the deleted secret {Secret} (purge protection or no purge permission); it stays recoverable until {RecoverableUntil}` | expected with purge protection: the `Purge` destroy policy then leaves the secret recoverable until that date, and the object records it |
| 8160 | Warning | `The current version of key {Key} changed from {OldVersion} to {NewVersion} ...` | only for a versionless Azure `KeyId`: someone created, imported or rotated a key version, and new data keys are wrapped under it. Expected after a planned rotation; otherwise investigate who can create key versions, and pin a version in `KeyId` |
| 8161 | Warning | `Wrap with the pinned key {Key} refused: Key Vault answered with version {Version}` | the vault or the SDK used another version than the one pinned in `KeyId`; the wrap failed and nothing was stored |
| 8036 | Error | `KMS Encrypt answered with key {KeyArn} instead of the configured key {ExpectedArn} ...` | the answer did not come from the configured key: the gateway uses only the region's public KMS endpoint, so check the region, an HTTPS proxy or TLS-inspecting middlebox on the path, and the key policy |
| 8037 | Warning | `KMS key {KeyId} now names {CurrentArn}, not {PinnedArn} ...` | the alias was moved: move it back, or restart the gateway to wrap with the new key (readiness reports Unsafe until then) |
| 8055 | Warning | `Secrets Manager refused the {Mode} deletion of secret {Secret} ({Code}); the secret is not scheduled for deletion` | Secrets Manager refused `DeleteSecret` for another reason than an earlier schedule (for example a secret with replica regions); remove the cause and destroy again |

Start-up warnings are logged as plain warnings, for example `Created a new, empty SQLite database for ...` in Production
mode, `Backend currently unreachable: ...`, and the plaintext cache warning.

### Log levels

Every module writes at four levels. Choose the level per category under `Logging:LogLevel` (and
`Logging:Syslog:LogLevel` for syslog):

| Level | For | Contents |
|---|---|---|
| `Information`, `Warning`, `Error` | everyone, always on | the events in the table above: what happened and what needs attention |
| `Debug` | operators | what the gateway decided and why: the client rule or token that matched, the namespace, backend and key used, cache hits and misses, why a request was refused, each backend call with its outcome and duration, reconciler, readiness and reload steps, and the effective configuration at start-up |
| `Trace` | developers | internal flow: KMIP message structure (tag names, types and lengths), Vault request routing, SQL operations by name, cloud request and response fields, retries, timings and state changes |

The bar for `Debug` and `Trace` together: from the log of a server alone, you can reconstruct what happened and why.
At no level does the gateway log key material, wrapped keys, KV secret data, tokens or their hashes, passwords,
peppers or cloud credentials. Byte strings and secret fields appear as lengths only. Object names, KV paths, principal
names, key IDs and ARNs, certificate subjects and thumbprints are logged: they are identifiers, not secrets.

Both levels are verbose; `Trace` writes several lines per KMIP request. Turn them on for the categories you are
looking at, for example `"KeysGateway.Kmip": "Debug"` or `"KeysGateway.Storage": "Trace"`. Durations are in
milliseconds. The categories are the class names, under `KeysGateway.Core`, `KeysGateway.Kmip`, `KeysGateway.Vault`,
`KeysGateway.Server`, `KeysGateway.Storage` and `KeysGateway.Backends`.

Components built at start-up log before the logging providers exist. Their events are held, up to 4,096, and written
as soon as the providers start. A held event carries the time it was written, not the time it happened. If more
events are held, the rest are dropped and counted in event 5304. Events written while the configuration is rejected
are written too, before the configuration errors.

### Debug and Trace events

The message texts are shortened. Ranges with one row share a theme; the exact texts are in the `Translations/*.arb`
file of each project.

#### Core (objects, namespaces, KV, storage, rate limiting)

| Event | Level | Message (start) | Meaning |
|---|---|---|---|
| 1020 | Debug | {Operation} by {Principal} in namespace {Namespace}: protector {Pro... | Operation start: principal, namespace and the protector/metadata/material backends used |
| 1021 | Debug | {Operation} by {Principal} in namespace {Namespace} refused: {Error... | An object operation was refused; error code and client-facing reason |
| 1022 | Debug | {Operation} by {Principal} refused: the client lacks the permission... | Permission check failed; which permission was missing |
| 1023 | Debug | Registering object {ObjectId} ({Kind}) in namespace {Namespace}: in... | Register/Create step: new object, initial state, counts, record ID |
| 1024 | Trace | Object {ObjectId}: name claimed at generation {Generation} | A name index entry was claimed |
| 1025 | Debug | Object {ObjectId}: the name is held by object {Holder} (status {Sta... | Name refused as duplicate; the holding object |
| 1026 | Trace | Object {ObjectId}: name generation {Generation} is free for re-use... | A name generation was free for re-use |
| 1027 | Debug | Provisional object {ObjectId} in namespace {Namespace} marked as ab... | Provisional object abandoned (duplicate name, too large, timeout) |
| 1028 | Debug | Provisional object {ObjectId} in namespace {Namespace} could not be... | Abandoning failed (lost CAS or backend unavailable) |
| 1029 | Debug | Object {ObjectId} in namespace {Namespace} committed at revision {R... | Registration committed |
| 1030 | Debug | Locate by {Principal} in namespace {Namespace} ({Mode}): {Candidate... | Locate result counts (name or index lookup) |
| 1031 | Debug | Material of object {ObjectId} in namespace {Namespace} requested in... | Get: material retrieval allowed or refused by state |
| 1032 | Debug | Material of object {ObjectId}: served from the plaintext cache | Get: plaintext cache hit |
| 1033 | Debug | Material of object {ObjectId}: not in the plaintext cache; decrypti... | Get: plaintext cache miss, decrypting |
| 1034 | Debug | Material of object {ObjectId}: the cached copy does not match the m... | Get: cached plaintext failed the MAC check and was dropped |
| 1035 | Debug | Object {ObjectId} in namespace {Namespace}: {Action} changes the st... | Lifecycle state transition (from/to) |
| 1036 | Trace | Object {ObjectId}: {Action} lost a compare-and-swap to a concurrent... | Lifecycle CAS lost; retry |
| 1037 | Debug | Destroy of object {ObjectId} in namespace {Namespace}: destroy poli... | Destroy: policy and material deletion due date |
| 1038 | Debug | Material record {RecordId} of destroyed object {ObjectId} tagged as... | Destroyed object's material tagged |
| 1039 | Debug | Deletion of material record {RecordId} of object {ObjectId} request... | Material deletion requested at the backend |
| 1040 | Debug | Deletion of material record {RecordId} of object {ObjectId} is not... | Material deletion not yet due (grace period) |
| 1041 | Debug | Material record {RecordId} of object {ObjectId} is already gone fro... | Material already gone from the store |
| 1042 | Debug | Reconciler in namespace {Namespace}: {Found} provisional objects, {... | Reconciler pass: provisional objects found/abandoned |
| 1043 | Debug | Destroyed-material retirement in namespace {Namespace}: {Pending} o... | Destroyed-material retirement pass summary |
| 1044 | Debug | Attribute change of object {ObjectId} in namespace {Namespace}: {Na... | Attribute change: name/group counts, dates changed |
| 1060 | Trace | Keys of namespace {Namespace} served from the keyring | Namespace keys served from the in-process keyring |
| 1061 | Debug | Loading the keys of namespace {Namespace} failed ({ExceptionType});... | Loading namespace keys failed; will retry |
| 1062 | Debug | Root key of namespace {Namespace} unwrapped by protector {Provider}... | Root key unwrapped: KEK provider, key ID, algorithm |
| 1063 | Debug | Namespace {Namespace} has no root key; a new one was wrapped by pro... | New root key wrapped (before the create-if-absent insert) |
| 1064 | Debug | Another gateway instance created the root key of namespace {Namespa... | Another instance created the root key first |
| 1065 | Debug | Root key of namespace {Namespace} matches the configured {Option} | Root key matches the configured RootKeyCheck |
| 1066 | Debug | Root key of namespace {Namespace} does not match the configured {Op... | Root key does not match RootKeyCheck (refused) |
| 1067 | Debug | Root key of namespace {Namespace} is not pinned: {Option} is not set | Root key not pinned (RootKeyCheck unset) |
| 1068 | Debug | Namespace {Namespace} has no root key document although {Option} is... | Root key document missing although pinned |
| 1069 | Debug | Root key document of namespace {Namespace} is malformed ({Exception... | Root key document malformed |
| 1070 | Debug | Unwrapping the root key of namespace {Namespace} by protector {Prov... | Root key unwrap failed at the KEK |
| 1080 | Debug | Sealed material record {RecordId} of object {ObjectId} ({Kind}) in... | Record sealed: which KEK (provider, key ID, algorithm) wrapped the DEK; record length |
| 1081 | Debug | Opened material record {RecordId} of object {ObjectId} in namespace... | Record opened: which KEK unwrapped the DEK; integrity check passed |
| 1082 | Debug | Integrity check of material record {RecordId} in namespace {Namespa... | Record integrity check failed, with reason |
| 1083 | Debug | Unwrapping the data key of material record {RecordId} by {Provider}... | DEK unwrap failed at the KEK |
| 1120 | Debug | KV {Operation} by {Principal}: mount {Mount} in namespace {Namespac... | KV operation start: principal, mount, namespace, path, backends |
| 1121 | Debug | KV {Operation} by {Principal} on mount {Mount}, path {Path} refused... | KV operation refused; error code and reason |
| 1122 | Debug | KV {Operation} by {Principal} refused: the client lacks the permiss... | KV permission check failed; missing permission |
| 1123 | Debug | KV {Operation} by {Principal} refused: the client is bound to names... | KV refused: principal bound to another namespace than the mount |
| 1124 | Trace | KV {Mount}/{Path}: live generation {Generation}, current version {V... | KV container loaded: generation, current version, versions kept |
| 1125 | Trace | KV {Mount}/{Path}: no live secret ({Generations} earlier generations) | KV secret has no live container |
| 1126 | Debug | KV read {Mount}/{Path}: requested version {Requested}, selected ver... | KV read version selection |
| 1127 | Debug | KV read {Mount}/{Path}: version {Version} does not exist (current {... | KV read: version does not exist |
| 1128 | Debug | KV read {Mount}/{Path}: version {Version} is {VersionState}; return... | KV read: version deleted or destroyed (metadata only) |
| 1129 | Debug | KV write {Mount}/{Path} refused: check-and-set is required (mount:... | KV write refused: CAS required but missing |
| 1130 | Debug | KV write {Mount}/{Path} refused: check-and-set {Cas} does not match... | KV write refused: CAS mismatch |
| 1131 | Debug | KV write {Mount}/{Path} refused: the mount is write-once and versio... | KV write refused: write-once mount with a live version |
| 1132 | Debug | KV write {Mount}/{Path}: check-and-set {Cas} matches the current ve... | KV write: CAS accepted |
| 1133 | Trace | KV {Operation} {Mount}/{Path}: lost a compare-and-swap to a concurr... | KV CAS lost to a concurrent change; retry |
| 1134 | Debug | KV write {Mount}/{Path}: version {Version} stored as material recor... | KV write: version stored as record (data length) |
| 1135 | Debug | KV write {Mount}/{Path}: {Count} oldest versions removed (keeping {... | KV write: old versions trimmed; their material follows the destroy policy |
| 1136 | Debug | KV {Mount}/{Path} version {Version}: served from the plaintext cache | KV read: plaintext cache hit |
| 1137 | Debug | KV {Mount}/{Path} version {Version}: not in the plaintext cache; de... | KV read: plaintext cache miss, decrypting |
| 1138 | Debug | KV {Mount}/{Path} version {Version}: the cached copy does not match... | KV read: cached plaintext failed the MAC check and was dropped |
| 1139 | Debug | KV {Operation} {Mount}/{Path}: versions {Versions} changed (revisio... | KV soft-delete/undelete/destroy: versions changed |
| 1140 | Debug | KV {Operation} {Mount}/{Path}: nothing to change | KV soft-delete/undelete/destroy: nothing to change |
| 1141 | Debug | KV destroy {Mount}/{Path}: destroy policy {Mode} ({Days} days), mat... | KV destroy: destroy policy and deletion due date |
| 1142 | Debug | KV {Mount} version {Version}: material record {RecordId} tagged as... | KV retirement: record tagged destroyed |
| 1143 | Debug | KV {Mount} version {Version}: deletion of material record {RecordId... | KV retirement: backend deletion requested |
| 1144 | Debug | KV {Mount} version {Version}: deletion of material record {RecordId... | KV retirement: deletion not yet due |
| 1145 | Debug | KV {Mount} version {Version}: material record {RecordId} is already... | KV retirement: record already gone |
| 1146 | Debug | KV retirement in namespace {Namespace}: {Secrets} secrets pending,... | KV retirement pass summary |
| 1147 | Trace | KV {Mount}: retirement progress of {Advanced} versions {Outcome} | KV retirement progress saved or lost to a race |
| 1148 | Debug | KV {Mount}: material record {RecordId} purged ({Reason}) | KV record that no secret references purged: lost-race, trimmed, write-failed (see 1608), reconciler (see 1614) |
| 1149 | Debug | KV list {Mount}/{Folder}: {Count} keys | KV list result count |
| 1150 | Debug | KV metadata of {Mount}/{Path} saved: max versions {MaxVersions}, ch... | KV metadata settings saved |
| 1151 | Debug | KV delete metadata {Mount}/{Path}: generation {Generation} ends; {V... | KV delete metadata: generation ends, versions destroyed |
| 1152 | Debug | KV {Operation} {Mount}/{Path}: the secret does not exist | KV operation on a secret that does not exist |
| 1220 | Debug | Rebuild of {Namespace}: the target metadata store holds nothing for... | Rebuild: target store is empty |
| 1221 | Debug | Rebuild of {Namespace}: listing pass {Pass} found {Records} materia... | Rebuild: listing pass result |
| 1222 | Debug | Rebuild of {Namespace}: the listing is stable after {Passes} passes... | Rebuild: listing stable |
| 1223 | Debug | Rebuild of {Namespace}: record {RecordId} skipped ({Reason}) | Rebuild: record skipped (destroyed or pending deletion) |
| 1224 | Debug | Rebuild of {Namespace}: record {RecordId} holds object {ObjectId} (... | Rebuild: record decrypted, object it holds |
| 1225 | Debug | Rebuild of {Namespace}: record {RecordId} failed verification: {Rea... | Rebuild: record failed verification (at the time it happens) |
| 1226 | Debug | Rebuild of {Namespace}: object {ObjectId} has {Records} records; us... | Rebuild: record chosen for an object |
| 1227 | Debug | Rebuild of {Namespace}: the {Records} records of object {ObjectId}... | Rebuild: object left out (records disagree) |
| 1228 | Debug | Rebuild of {Namespace}: object {ObjectId} loses a name to a newer o... | Rebuild: name conflict |
| 1229 | Debug | Rebuild of {Namespace}: KV {Mount} version {Version} has {Records}... | Rebuild: record chosen for a KV version |
| 1230 | Debug | Rebuild of {Namespace}: the {Records} records of KV {Mount} version... | Rebuild: KV version records disagree |
| 1240 | Debug | Consistency check of {Namespace} (deep: {Deep}): {Entries} metadata... | Consistency check start |
| 1241 | Debug | Consistency check of {Namespace}: the root key unwraps | Consistency check: root key unwraps |
| 1242 | Debug | Consistency check of {Namespace}: the root key is unusable: {Reason} | Consistency check: root key unusable |
| 1243 | Debug | Consistency check of {Namespace}: no root key document ({Entries} m... | Consistency check: no root key document |
| 1244 | Debug | Consistency check of {Namespace}: {Objects} objects, {Names} name e... | Consistency check: documents read |
| 1245 | Debug | Consistency check of {Namespace}: {Listed} material records listed,... | Consistency check: material listed |
| 1246 | Debug | Consistency check of {Namespace}: {Verified} material records decry... | Consistency check: deep verification count |
| 1247 | Debug | Consistency check of {Namespace}: {Severity} {Code} on {Subject} | Consistency check: one finding |
| 1248 | Debug | Consistency check of {Namespace} finished: {Findings} findings | Consistency check finished |
| 1300 | Trace | In-memory material store: {Operation} record {RecordId} in {Namespa... | In-memory material store operation and outcome |
| 1301 | Trace | In-memory material store: listed {Count} records in {Namespace} | In-memory material store listing |
| 1302 | Trace | In-memory material store: record {RecordId} in {Namespace} removed:... | In-memory record's deletion window ended |
| 1310 | Trace | In-memory metadata store: {Operation} {Key} in {Namespace}: {Outcome} | In-memory metadata store operation and outcome |
| 1311 | Trace | In-memory metadata store: query in {Namespace}, prefix {Prefix}, {C... | In-memory metadata store query |
| 1320 | Trace | Material record cache hit: record {RecordId} in {Namespace} | Record cache hit |
| 1321 | Trace | Material record cache miss: record {RecordId} in {Namespace}; readi... | Record cache miss (reading from the inner store) |
| 1322 | Trace | Material record cache: record {RecordId} in {Namespace} not found i... | Record not found in the inner store |
| 1323 | Trace | Material record cache: record {RecordId} in {Namespace} evicted (le... | Record cache LRU eviction |
| 1324 | Debug | Material record cache reached its capacity of {Capacity} records; l... | Record cache reached capacity (logged once) |
| 1325 | Trace | Material record cache: record {RecordId} in {Namespace} dropped ({O... | Record dropped from the cache (destroy/deletion) |
| 1340 | Trace | Plaintext cache hit: record {RecordId} in {Namespace} | Plaintext cache hit |
| 1341 | Trace | Plaintext cache miss: record {RecordId} in {Namespace} | Plaintext cache miss |
| 1342 | Trace | Plaintext cache: the entry for record {RecordId} in {Namespace} exp... | Plaintext cache entry expired |
| 1343 | Trace | Plaintext cache: stored record {RecordId} in {Namespace} for {TtlSe... | Plaintext cache entry stored, with TTL |
| 1344 | Trace | Plaintext cache at its capacity of {Capacity} entries: {Expired} ex... | Plaintext cache at capacity: expired removed, live evicted |
| 1345 | Trace | Plaintext cache: the entry for record {RecordId} in {Namespace} was... | Plaintext cache entry evicted |
| 1346 | Trace | Plaintext cache: the entry for record {RecordId} in {Namespace} was... | Plaintext cache entry removed (destroy) |
| 1347 | Debug | Plaintext cache cleared: {Count} entries zeroed | Plaintext cache cleared on dispose |
| 1348 | Debug | Plaintext cache: {Count} expired entries zeroed | the periodic sweep removed expired entries |
| 1349 | Trace | Plaintext cache: record {RecordId} in {Namespace} ({Length} bytes) was not cached ... | value too large, or removed while it was read |
| 1360 | Trace | Development protector: wrapped a {Length}-byte key with key {KeyId}... | Development protector wrap |
| 1361 | Trace | Development protector: unwrapped a key with key {KeyId} for namespa... | Development protector unwrap |
| 1362 | Debug | Development protector: unwrap for namespace {Namespace}, purpose {P... | Development protector refused an unwrap |
| 1372 | Debug | Retiring the material of destroyed object {ObjectId} in namespace {... | The material store still refuses a retirement step; event 1008 was the warning for this object |
| 1373 | Debug | Object {ObjectId}: after claiming a name at generation {Generation}... | A concurrent claim of the same name was found after the claim; this claim is withdrawn and the request refused as a duplicate |
| 1374 | Trace | Object {ObjectId}: took over name generation {Generation} from obje... | A name index entry of an abandoned registration (or a missing object) was re-used |
| 1375 | Debug | Object {ObjectId} in namespace {Namespace}: {Count} names added by... | Names of a refused attribute change withdrawn (restored: document put back; removed: only the names) |
| 1380 | Debug | Object {ObjectId} in namespace {Namespace}: a name given back after... | A name that a refused change gave back to an object was claimed by another object meanwhile; it is removed from the first object |
| 1400 | Debug | Rate limit: refused {Permits} permits for {Principal} over {Protoco... | Rate limit refused (principal or remote host, protocol, bucket) |
| 1401 | Debug | Rate limit: refused {Permits} permits for {Principal} over {Protoco... | Rate limit refused: more permits than the burst |
| 1402 | Trace | Rate limit: {Permits} permits granted to {Principal} over {Protocol} | Rate limit permit granted |
| 1500 | Trace | Transit key cache hit: record {RecordId} in {Namespace} | Transit key cache hit |
| 1501 | Trace | Transit key cache miss: record {RecordId} in {Namespace} | Transit key cache miss |
| 1502 | Trace | Transit key cache: the entry for record {RecordId} in {Namespace} e... | Transit key cache entry expired |
| 1503 | Trace | Transit key cache: stored record {RecordId} in {Namespace} for {Ttl... | Transit key cache entry stored, with its lifetime |
| 1504 | Debug | Transit key cache at its capacity of {Capacity} entries: {Expired} ... | Transit key cache at capacity: expired and evicted counts |
| 1505 | Trace | Transit key cache: the entry for record {RecordId} in {Namespace} w... | Transit key cache entry evicted (oldest first) |
| 1506 | Trace | Transit key cache: the entry for record {RecordId} in {Namespace} w... | Transit key cache entry removed |
| 1507 | Debug | Transit key cache cleared: {Count} entries zeroed | Transit key cache cleared on dispose |
| 1520 | Debug | Transit {Operation} by {Principal}: mount {Mount} in namespace {Na... | Transit operation started (mount, namespace, key, backends) |
| 1521 | Debug | Transit {Operation} by {Principal} on mount {Mount}, key {Key} refu... | Transit operation refused; error code and reason |
| 1522 | Debug | Transit {Operation} by {Principal} refused: permission-missing {Mi... | Transit refusal: missing permission |
| 1523 | Debug | Transit {Operation} by {Principal} refused: the client is bound to... | Transit refusal: mount of another namespace |
| 1524 | Debug | Transit {Operation} {Mount}/{Key}: key-not-found | Transit key not found |
| 1525 | Debug | Transit create {Mount}/{Key}: the key exists (latest version {Vers... | Transit create of an existing key; left unchanged |
| 1526 | Debug | Transit {Operation} {Mount}/{Key}: version {Version} stored as mat... | Transit key version stored (record id, material length) |
| 1527 | Debug | Transit {Operation} {Mount}/{Key} refused: unsupported-field {Field} | Transit refusal: a setting the gateway does not implement |
| 1528 | Debug | Transit rotate {Mount}/{Key} refused: too-many-versions ({Versions... | Transit refusal: version cap reached |
| 1529 | Debug | Transit config {Mount}/{Key} refused: {Reason} ({Field} {Value}; l... | Transit config refused: negative, above-latest, below-min-decryption |
| 1530 | Debug | Transit list {Mount}: {Count} keys | Transit list result count |
| 1531 | Debug | Transit config {Mount}/{Key}: nothing changed | Transit config without changes |
| 1532 | Debug | Transit {Mount}: material record {RecordId} purged ({Reason}) | Transit record that no key document references purged: lost-race, write-failed (see 1606), reconciler (see 1614) |
| 1540 | Trace | Transit {Mount}/{Key}: live generation {Generation}, latest versio... | Transit key document loaded |
| 1541 | Trace | Transit {Mount}/{Key}: no live key ({Generations} earlier generati... | Transit key document absent |
| 1542 | Trace | Transit {Operation} {Mount}/{Key}: lost a compare-and-swap to a co... | Transit compare-and-swap retry |
| 1550 | Debug | Transit {Operation} {Mount}/{Key}: version {Version} used (request... | Transit key version chosen (requested, latest, min decrypt/encrypt); once per version and request |
| 1551 | Debug | Transit {Operation} {Mount}/{Key} refused: {Reason} (version {Vers... | Transit item refused, with its reason code; logged for single-item requests only (a batch logs its refused items at Trace as 1552 and the counts at Debug as 1553) |
| 1552 | Trace | Transit {Operation} {Mount}/{Key}: batch item {Index}: {Outcome} (... | Transit batch item outcome (ok or reason code); batches only |
| 1553 | Debug | Transit {Operation} {Mount}/{Key}: {Items} items, {Failed} failed ... | Transit request outcome: items, failed items by reason, duration |
| 1554 | Debug | Transit {Mount}/{Key}: version {Version} taken from the key cache | Transit key version taken from the key cache |
| 1555 | Debug | Transit {Mount}/{Key}: version {Version} not in the key cache; rea... | Transit key version not in the key cache |
| 1556 | Debug | Transit {Mount}/{Key}: the cached copy of version {Version} does n... | Transit cached key version did not match the key document; discarded |
| 1557 | Debug | Transit {Mount}/{Key}: version {Version} unwrapped from material r... | Transit key version unwrapped, with duration |
| 1558 | Debug | Transit encrypt {Mount}/{Key}: the key does not exist; creating it... | Transit encrypt auto-creates a missing key |
| 1559 | Debug | Transit encrypt {Mount}/{Key}: the key does not exist and is not c... | Transit encrypt does not auto-create a missing key: permission-missing, not-requested |
| 1560 | Debug | Transit {Operation} {Mount}/{Key} refused: batch-too-large ({Items... | Transit refusal: batch-too-large |
| 1561 | Debug | Transit datakey {Mount}/{Key} refused: invalid-bits {Bits} | Transit datakey refused: invalid-bits |
| 1562 | Debug | Transit datakey {Mount}/{Key}: {Length}-byte data key encrypted un... | Transit data key generated (length, version, plaintext returned) |
| 1563 | Trace | Transit {Operation} {Mount}/{Key}: {Items} items; {PlaintextBytes}... | Transit request shape: item count, lengths of plaintext, ciphertext and context |
| 1589 | Debug | Rebuild of {Namespace}: Transit {Mount}/{Key} restored from gener... | Rebuild: a Transit key restored from its newest generation, and how many records of earlier generations were left out |
| 1591 | Debug | Transit delete {Mount}/{Key} refused: {Reason} | Transit delete refused: deletion-not-allowed, destruction-disabled |
| 1593 | Debug | Transit {Mount}/{Key} version {Version}: material record {RecordI... | Transit retirement: record tagged destroyed |
| 1594 | Debug | Transit {Mount}/{Key} version {Version}: deletion of material rec... | Transit retirement: backend deletion requested |
| 1595 | Debug | Transit {Mount}/{Key} version {Version}: deletion of material rec... | Transit retirement: deletion not yet due |
| 1596 | Debug | Transit {Mount}/{Key} version {Version}: material record {RecordI... | Transit retirement: record already gone |
| 1597 | Debug | Transit retirement in namespace {Namespace}: {Keys} keys pending,... | Transit retirement pass summary, with saves lost to a concurrent change |
| 1599 | Debug | Rebuild of {Namespace}: Transit {Mount}/{Key} version {Version} h... | Rebuild: record chosen for a Transit key version, and how many different materials claimed it |
| 1607 | Debug | Transit key cache: {Count} expired entries zeroed | the periodic sweep of the Transit key cache removed expired entries |
| 1609 | Trace | {Engine} {Mount}: checking whether {Key} references material r... | after a failed KV write, Transit create or rotate: one step of the check before a purge: referenced, fenced, inserted, changed, missing, failed, with duration |
| 1610 | Debug | {Engine} {Mount}: material record {RecordId} could not be purg... | an unreferenced record that could not be purged was tagged as destroyed, so a metadata rebuild skips it |
| 1612 | Debug | {Engine} {Mount}: material record {RecordId} left to the recon... | a record whose write outcome is unknown, or whose purge failed, waits for the reconciler: unknown, purge-failed |
| 1614 | Debug | {Engine} {Mount}: the reconciler checked material record {Reco... | the reconciler settled a waiting record: referenced, purged, kept |
| 1616 | Debug | Leftover sweep of {Namespace}: {Candidates} destroyed records without a deletion request ... | how many leftover records the daily sweep found and handed to the destroy policy |
| 1615 | Debug | {Engine} reconciler run in namespace {Namespace}: {Checked} mat... | how many waiting records the reconciler checked and settled in a namespace |

#### KMIP

| Event | Level | Message (start) | Meaning |
|---|---|---|---|
| 2101 | Debug | `KMIP request from {Remote} by {Principal}: version {Version}, {BatchCount} batch items ({Operations}), {Length} bytes` | a request was decoded |
| 2102 | Debug | `KMIP request from {Remote} asks for protocol version {Requested}; answered with {Version}` | version downgraded within the same major version |
| 2103 | Debug | `KMIP request from {Remote} refused: protocol version {Requested} is not supported` | unsupported version |
| 2104 | Debug | `KMIP request from {Remote} refused before any batch item ran: {Reason}: {Message}` | invalid header, batch count mismatch, too many items, not a Request Message |
| 2105 | Debug | `KMIP batch item {Index} ({Operation}) of {Principal} succeeded in {DurationMs} ms; object {ObjectId}` | item succeeded |
| 2106 | Debug | `KMIP batch item {Index} ({Operation}) of {Principal} failed in {DurationMs} ms: {Reason}: {Message}` | item failed; the Result Message sent to the client |
| 2107 | Debug | `KMIP batch of {Principal} stopped after item {Index} failed ...` | Batch Error Continuation Option Stop |
| 2108 | Debug | `KMIP request from {Remote} answered in {DurationMs} ms: {Succeeded} of {BatchCount} batch items succeeded ...` | request done |
| 2109 | Debug | `KMIP response to {Principal} replaced by Response Too Large ...` | response size limit |
| 2110 | Debug | `KMIP request from {Remote} denied for all {Count} batch items: {Reason}` | rate limit, unknown client or credential refusal |
| 2120, 2121 | Trace | `KMIP request from {Remote}: {Structure}`, `KMIP response to {Remote}: {Structure}` | TTLV tree: tag names, types, enumerations; strings and bytes as lengths only; key material and credentials never walked; bounded |
| 2122 | Trace | `KMIP request from {Remote} ({Length} bytes) is not valid TTLV: {ErrorCode} at offset {Offset}, item {Tag}` | decode failure detail |
| 2123, 2126 | Trace | `... field {Tag} has type {Type}, expected {Expected}` | wrong field type (inside or outside a batch item) |
| 2124 | Trace | `KMIP batch item {Index} ({Operation}) routed to {Handler}` | routing |
| 2125 | Trace | `KMIP ID Placeholder set to {ObjectId} by batch item {Index}` | state change |
| 2201, 2202 | Debug | `KMIP Create of {Principal}: ...`, `KMIP Register of {Principal}: ...` | Create/Register parameters (material length only) |
| 2203 | Debug | `KMIP Get of {ObjectId} by {Principal}: key format {KeyFormat}` | Get |
| 2204–2206 | Debug | `KMIP Locate of {Principal}: filter ...`, `... {Total} objects match, {Returned} returned`, `... Storage Status Mask ...` | Locate filter and result |
| 2207 | Debug | `KMIP {Operation} of {ObjectId} by {Principal}: requested ...; {Returned} of {Available} attributes returned` | Get Attributes |
| 2208, 2209 | Debug | `KMIP {Operation} of {ObjectId} by {Principal}: attribute {Attribute} ...` | attribute changes |
| 2210 | Debug | `KMIP Revoke of {ObjectId} by {Principal}: reason {ReasonCode} ...` | Revoke |
| 2211 | Debug | `KMIP {Operation} of {ObjectId} by {Principal}` | Activate, Destroy, Get Attribute List |
| 2212 | Debug | `KMIP Destroy of {ObjectId} refused: the state of the object does not allow it ...` | Destroy in the wrong state |
| 2213, 2214 | Debug | `KMIP Query of {Principal}: ...`, `KMIP Discover Versions of {Principal}: ...` | Query, Discover Versions |
| 2220–2222 | Trace | `KMIP {Operation}: {Count} request attributes ...`, `... attributes mapped ...`, `... attributes encoded ...` | attribute names and types, no values |
| 3101 | Debug | `KMIP connection accepted from {Remote}; TLS handshake started ...` | accept |
| 3102 | Debug | `KMIP TLS session with {Remote} established in {DurationMs} ms: {Protocol}, cipher suite {CipherSuite}` | handshake done |
| 3103, 3104 | Debug | `KMIP client certificate of {Remote}: subject ..., issuer ..., thumbprint ...`, `... presented no client certificate` | client certificate |
| 3105 | Debug | `Client certificate {Thumbprint} matches client rule {Rule} on {Criteria} ...` | which rule matched and on what |
| 3106 | Debug | `Client certificate {Thumbprint} matches none of the {Rules} client rules. Its CN is ...` | no rule matched: what a rule could match on |
| 3107 | Trace | `Client rule {Rule} does not match certificate {Thumbprint}: {Criteria} differ` | per-rule mismatch |
| 3108–3110 | Debug | `Client certificate {Thumbprint} ({Subject}) chains to a trusted client root ...` / `refused: {Status} ...` | chain validation result |
| 3111 | Debug | `KMIP connection from {Remote} as {Principal} closed ({Cause}) after {Requests} requests and {DurationMs} ms` | Cause: client-closed, unknown-client, certificate-expired, timeout, framing-error, io-error, handshake-failed, client-hello-too-large, not-client-hello, refused, error, shutdown |
| 3112, 3113 | Debug | `KMIP header credential of {Principal} from {Remote} accepted`, `... carries a header credential, but its client rule expects none` | header credential outcome |
| 3120, 3121 | Trace | `KMIP message {Request} of {Length} bytes read from {Remote}`, `KMIP response ... written ...` | framing and timing |
| 3122, 3123 | Trace | `KMIP handshake slot refused for {Address} ...`, `... took a connection slot ...` | backpressure |
| 3124 | Trace | `KMIP connection from {Remote} timed out in phase {Phase} ...` | Phase: client-hello, handshake, idle, message, write |
| 3125 | Trace | `KMIP framing error from {Remote}: {ErrorCode} at offset {Offset}` | framing detail |
| 3126 | Debug | `KMIP connection from {Remote} matches no client rule: it takes no connection slot ...` | a certificate from a trusted CA without a rule |
| 3127 | Trace | `KMIP handshake slot refused for {Address}: the {Limit} slots for addresses without a recently authenticated client are in use ...` | backpressure: the share for unknown addresses is full; the reserved slots stay free for known clients |
| 3128 | Trace | `KMIP client address {Address} remembered as authenticated ...` | a client with a matching certificate had its first request processed from a new address |
| 3129 | Debug | `KMIP listener: a pending connection failed before it was accepted ({Error}) ...` | a connection reset or aborted before accept; the listener accepts the next one at once |
| 3132 | Debug | `KMIP client rules or trusted client CAs changed: {Count} known client addresses forgotten ...` | a reload changed what decides a match, or turned KMIP off; clients use the reserved handshake slots again after their next connection with a matching certificate |
| 3136 | Trace | `KMIP client address {Address} is established ...` | the address authenticated again an hour or more after it was first added; new addresses no longer push it out of the known list |
| 3137 | Debug | `KMIP client address {Address}, last used {IdleMinutes} minutes ago, dropped from the full known list to make room for {NewAddress} ...` | the known list is full: the recent (not established) address used longest ago makes room; many of these mean many new addresses with matching certificates |
| 3138 | Trace | `KMIP client address {Address} is no longer established ...` | the established part of the known list (3,072 addresses) is full; the address stays known as a recent one |

#### Vault API and server

| Event | Level | Message (start) | Meaning |
|---|---|---|---|
| 4100 | Trace | `Vault request {Method} {Path} from {Remote}: query parameters ...` | request received; query parameter names only |
| 4101 | Debug | `Vault request {Method} from {Remote} refused (400): the request path is not under {Prefix} ...` | invalid request path |
| 4102 | Trace | `Vault probe {Operation} answered with status {Status} in {ElapsedMs} ms` | health, seal-status or leader probe |
| 4103 | Debug | `Vault request {Method} {Path}: operation {Operation} by {Principal} completed with status {Status} in {ElapsedMs} ms` | final status and duration of every request |
| 4104 | Trace | `Vault request carries the namespace header {VaultNamespace} ...` | X-Vault-Namespace applied |
| 4105 | Debug | `Vault request {Method} {Path}: system endpoint {Operation} for token {TokenName}` | lookup-self or sys/mounts |
| 4106 | Debug | `Vault request {Method} {Path} routed: operation ..., mount ... (namespace ...)` | the route that matched |
| 4107 | Debug | `Vault request {Method} {Path} refused (403): no mount of token {TokenName} covers the path ...` | why a request got 403 |
| 4108 | Debug | `Vault request {Method} {Path} on mount {Mount} answered {Status}: no endpoint ...` | 404/405 unsupported path or method |
| 4109 | Debug | `Vault mount lookup of {Path} answered {Status} ...` | sys/mounts/{path} 400 or 403 |
| 4110 | Debug | `Vault patch of {Path} refused (415) ...` | PATCH without merge-patch content type |
| 4111 | Debug | `Vault request {Operation} by {Principal} refused with status {Status} ({Error}): {Reason}` | refusal with reason (permission, CAS, ...) |
| 4112 | Debug | `Vault request {Operation} answered 503: the backend is unavailable ...` | backend unreachable |
| 4113 | Debug | `Vault request {Operation} refused (400): the request body is not valid JSON` | malformed JSON |
| 4114 | Debug | `Vault request {Operation} refused with status {Status}: the request body could not be read or exceeds ...` | body unreadable or too large |
| 4115 | Trace | `Vault request body: {Size} bytes, top-level fields [...], {DataFields} fields in data` | body shape; data never logged |
| 4116 | Debug | `Vault request {Operation} of {Path} on mount {Mount}: nothing found ... (404)` | why a read/list/metadata got 404 |
| 4120 | Debug | `Vault token accepted: configured token {TokenName} ...` | which configured token matched |
| 4121 | Debug | `Vault token refused: the request presents no token` | no token |
| 4122 | Debug | `Vault token refused: it is not a gateway token ...` | malformed token |
| 4123 | Debug | `Vault token refused: it matches none of the {Count} configured tokens` | unknown token |
| 4124 | Debug | `Configured Vault token {TokenName} was skipped: its hash is not hexadecimal` | unreadable configured hash |
| 4125 | Debug | `Vault tokens replaced: {Count} tokens ({Names})` | token list reloaded |
| 4128 | Trace | `Connection to the {Listener} endpoint from {Remote} accepted: {Open} open from this address, {Total} in all` | a connection to the Vault or health listener took a slot |
| 4200 | Trace | `Vault Transit request {Method} {Path} routed: operation ..., mount ... (namespace ...), endpoint ..., key ...` | the Transit route that matched |
| 4201 | Trace | `Vault Transit {Operation} {Mount}/{Key} body: fields [...], batch_input {BatchItems} items with fields [...]; lengths ...` | Transit body shape; field names and lengths of plaintext, ciphertext and context, never values |
| 4202 | Debug | `Vault Transit {Operation} {Mount}/{Key}: {Items} items, {Failed} failed (batch: ...); answered {Status}` | outcome of an encrypt, decrypt or rewrap request |
| 4203 | Debug | `Vault Transit {Operation} {Mount}/{Key} refused (400): field {Field}, reason {Reason}` | a request field refused: `bad-base64`, `invalid-value`, `unsupported-field`, `missing-batch-input`, `context-in-some-items` (a batch with a context in some items only), `duplicate-field` (a field name used twice in the body or in an item) |
| 4204 | Debug | `Vault Transit {Operation} {Mount}/{Key} by {Principal} refused (403) before the request body was read: {Reason} (missing: ...)` | a key create or config, encrypt, decrypt, rewrap or datakey refused before its body was read: `permission-missing` or `namespace-mismatch` |
| 4207 | Debug | `Vault KV {Operation} {Mount}/{Path} by {Principal} refused (403) before the request body was read: permission-missing (missing: ...)` | a KV write, patch, metadata update, delete, undelete or destroy refused before its body was read |
| 4205 | Debug | `Vault Transit {Operation} {Mount}/{Key} refused (400) before the items were read: batch-too-large (...)` | a batch over 1,000 items, refused before its items were read |
| 4206 | Debug | `Vault Transit {Operation} {Mount}/{Key}: the key name does not match Vault's name pattern; {Action}` | a key name Vault would not accept: `create-refused` (answered 404 `unsupported path`) or `no-auto-create` (encrypt does not create the key) |
| 5010 | Debug | `Reconciliation cycle started: {Count} namespaces` | cycle start |
| 5011 | Debug | `Reconciled namespace {Namespace} in {ElapsedMs} ms: ...` | per-namespace result |
| 5012 | Debug | `Reconciling namespace {Namespace} failed at step {Step} ...` | which step failed |
| 5013 | Debug | `Namespace {Namespace} skipped by the reconciler ...` | skipped namespace |
| 5014 | Debug | `Reconciliation cycle completed in {ElapsedMs} ms ...` | cycle end |
| 5015 | Trace | `Reconciler step {Step} in namespace {Namespace}: {Count} items in {ElapsedMs} ms` | per-step count and duration; the steps are `lookup`, `abandon-registrations`, `retire-objects`, `retire-kv`, `retire-transit` and `sweep-leftovers` (last; once after the start, then daily, or after an hour when it failed or was skipped) |
| 5016 | Debug | `Next leftover sweep of namespace {Namespace} in {Delay} ({Outcome})` | when the leftover sweep runs next: `completed` (a day), `skipped` because of check errors or `failed` (an hour) |
| 5110 | Debug | `Material store backup of backend {Backend} scheduled ...` | backup schedule |
| 5111 | Debug | `Material store backup of backend {Backend} written to {File} in {ElapsedMs} ms` | backup succeeded |
| 5112 | Debug | `Material store backup of backend {Backend} failed at step {Step} ...` | which step failed |
| 5113 | Trace | `Expired deleted records of backend {Backend} purged ...` | purge detail |
| 5114 | Trace | `Old backup {File} of backend {Backend} deleted ...` | retention pruning |
| 6050 | Debug | `Backup directory {Directory} holds {Count} files named like scheduled backups of backend {Backend} that the gateway did not record ...` | files that retention neither counts nor deletes: copies, planted files, or backups from before the gateway recorded them |
| 5210 | Debug | `Readiness check {Check} ({Component}): {Status} in {ElapsedMs} ms` | every check, every run |
| 5211 | Debug | `Readiness checks completed in {ElapsedMs} ms ...` | run summary |
| 5212 | Trace | `Readiness check {Check} ({Component}) detail: {Detail}` | problem detail |
| 5213 | Trace | `Readiness checks started ...` | run start |
| 5310 | Debug | `Effective configuration: mode {Mode} ...` | configuration summary |
| 5311–5323 | Debug | `Metadata store ...`, `Backend ...`, `Namespace ...`, `KMIP ...`, `Vault ...`, `Health ...`, `Rate limit ...`, `Localization ...` | effective configuration, one event per item; names and identifiers only, never secrets |
| 5324 | Debug | `Start-up health check of {Component}: {Status} in {ElapsedMs} ms` | start-up backend check |
| 5325 | Trace | `Start-up health check of {Component} reported: {Problems}` | check detail |
| 5326 | Debug | `The configuration was rejected after {ElapsedMs} ms with {Count} problems; the components built so far were released` | composer failed while building |
| 5327 | Debug | `Gateway components built in {ElapsedMs} ms ...` | composer succeeded |
| 5328 | Debug | `{Setting}: the database {Path} does not exist yet and is created` | new SQLite database |
| 5329 | Trace | `Backend {Backend} built: store {StoreClass}, protector {ProtectorClass} ...` | component classes |
| 5330 | Trace | `Reloadable settings built ...` | reload build |
| 5331 | Debug | `The configuration was rejected after {ElapsedMs} ms with {Count} problems; no components were built` | the configuration check before building failed |
| 5332 | Debug | `Vault Transit mount {Mount}: namespace {Namespace}` | effective configuration of a Transit mount |
| 6010, 6011 | Debug | `Configuration reload triggered: ...` | reload trigger (configuration, or certificate/CA/pepper file) |
| 6012–6014 | Trace | file poll, debounce, restart fingerprint (short hash prefixes) | reload internals |
| 6015, 6016 | Debug | `Settings that need a restart differ ... in: {Sections}` | which sections need a restart |
| 6017, 6018 | Debug | `KMIP client rules: ... added ... removed ...`, `Vault tokens: ...` | rule and token changes (names) |
| 6019, 6020 | Debug | `KMIP settings applied: certificate ...`, `Vault certificate applied: ...` | certificates applied |
| 6021 | Debug | `The new {Section} settings are valid but not applied ...` | endpoint not running |
| 6022 | Trace | `{Released} replaced certificates released ...` | certificate retirement |
| 6023 | Debug | `Watching the configuration for changes ...` | reloader started |
| 6024 | Debug | `Reloadable settings applied in {ElapsedMs} ms` | reload duration |
| 6070 | Debug | `Watching the configuration and the license key file for changes ...` | license monitor started; the key is checked again (events 7300–7305) after each configuration reload and each change of the key file |

#### Storage, licensing and cloud backends

| Event | Level | Message (start) | Meaning |
|---|---|---|---|
| 7100–7102 | Debug | `Metadata schema: the database is at version ...`, `Applying metadata schema migration ...`, `... upgraded ... in {ElapsedMs} ms` | schema version and migrations |
| 7103 | Debug | `The metadata database was busy or locked during {Statement} ...` | busy timeout ran out; the request fails as unavailable |
| 7110–7117 | Trace | `SQL insert ...`, `SQL update-cas ...`, `SQL select ...`, `SQL query-index ...` | SQL operations by name: namespace, key, version, rows, lengths, duration; never bodies or index values |
| 7200, 7201 | Debug | `Opening the SQLite {Store} database {Path} ...`, `... is open and its schema is ready ({ElapsedMs} ms)` | store opening |
| 7202, 7203 | Debug | `Backing up the SQLite {Store} database ...`, `Backed up ... in {ElapsedMs} ms ({Bytes} bytes)` | backup |
| 7204 | Debug | `The metadata database {Path} is at schema version {From}; backing it up before the upgrade ...` | pre-migration backup |
| 7205 | Debug | `The SQLite {Store} database {Path} stayed busy or locked during {Statement} ...` | busy or locked after SQLite's retries |
| 7206, 7207 | Debug | `Material record {Namespace}/{Id} already exists with identical/different content ...` | idempotent retry or conflict |
| 7208–7211 | Debug | `Material record ... is scheduled for deletion ...`, `... not scheduled ...`, `... deleted immediately ...`, `Removed {Count} material records ...` | deletion decisions |
| 7212 | Debug | `SQLite material database {Path} health check: {Status} ...` | health result |
| 7224 | Debug | `SQLite material database {Path}: write-ahead log checkpointed and truncated after {Reason} ...` | after records were removed (purge or expired), the `-wal` file keeps no earlier version of their pages |
| 7225 | Debug | `SQLite material database {Path}: the write-ahead log could not be truncated after {Reason} ...` | another connection was reading; removed records stay in the `-wal` file until the next removal or expiry pass (at most one backup interval) |
| 7228 | Debug | `SQLite material database {Path}: the backup records now carry a sequence number ...` | once, when a material database made by an earlier version is opened; retention then orders backups by sequence, not by time |
| 7226, 7227 | Trace | `SQL {Statement} backup record {Path} ...`, `SQL list backup records ...` | the scheduled backups recorded in the material database (record, forget, list) |
| 7220–7223 | Trace | `SQL insert material ...`, `SQL select material ...`, `SQL {Statement} material ...`, `SQL list material ...` | material SQL operations; payload length only |
| 7310 | Debug | `Checking the license key ({Trigger}): {Path}` | start of a license check; trigger `startup`, `configuration-reload`, `key-file-changed` or `command`; the path that is read |
| 7311 | Trace | `License key file {Path}: {Status}, {Length} bytes` | what reading the file found: `read`, `missing`, `unreadable`, `empty` or `too-large` |
| 7312 | Debug | `License key validation: {Outcome}, detail {Detail}, license ID {LicenseId}, signer {Signer}, root {Root}` | the validation result; the license ID only when it can be trusted (an authentic or withdrawn key), the signer and root certificate thumbprints when known; `-` when not |
| 7313 | Debug | `License evaluation: term {Term}, version coverage failures {VersionFailures}, update eligibility {UpdateEligibility}, check took {ElapsedMs} ms` | for an authentic key: term (`perpetual`, `active`, `grace-period`, `expired`), the version restrictions this build fails, and whether the local date is within update eligibility (never a reason to refuse) |
| 8000 | Debug | `{Service} {Operation} on {Target} succeeded (HTTP {Status}, {ElapsedMs} ms, request {RequestId})` | AWS call succeeded |
| 8001 | Debug | `{Service} {Operation} on {Target} failed with {ErrorCode} (HTTP {Status}, ...); handled as {Handling}` | AWS error and how the gateway handles it |
| 8002, 8003 | Debug | `... did not reach the service ...`, `... did not complete within the operation timeout ...` | network failure or deadline |
| 8010–8022 | Debug | `Secret {Secret} ...` | Secrets Manager decisions: idempotent retry, refusals, deletion scheduling, staging labels, restore, destroyed mark, health |
| 8030, 8031 | Debug | `KMS key {KeyId} resolved to {KeyArn} ...; unwrap accepts {Allowed}` | KEK ARN and allowed keys |
| 8032, 8033 | Debug | `Unwrap refused without calling KMS: ...` | AllowedKeyArns check failed, or other provider / malformed |
| 8034, 8035 | Debug | `AWS KMS health check of key {KeyId}: {Status} ...` | KMS key health |
| 8050, 8051 | Trace | `{Service} {Operation} request: {Parameters}`, `... response: {Details}` | request and response fields; secrets and ciphertext as lengths only |
| 8052 | Trace | `Unwrap: the wrapped key names KMS key {KeyArn}, which is allowed` | key check passed |
| 8053 | Debug | `Secret {Secret} is already scheduled for deletion; nothing to mark destroyed` | destroyed mark skipped for a record already on its way out |
| 8054 | Debug | `AWS KMS health check of key {KeyId}: the alias names another key; checking the resolved key {PinnedArn}` | after an alias move, health checks the key that still wraps new data keys |
| 8100–8103 | Debug | `Key Vault {Api} on {Target}: HTTP {Status} in {ElapsedMs} ms`, `... failed ...` | Azure call outcome and how it is handled |
| 8104 | Debug | `Azure credential: {Kind} ({CredentialType}; client ID ..., tenant ID ..., certificate file ...)` | credential kind (identifiers and path only) |
| 8110–8119 | Debug | `Secret {Secret} ...` | Key Vault secrets decisions: retry, refusals, soft delete, purge, recover, destroyed mark, health |
| 8130–8133 | Debug | `Wrap refused ...`, `Unwrap refused ...`, `Key Vault refused {Operation} ...` | why a wrap or unwrap was refused |
| 8134, 8135 | Debug | `Key Vault key {Key} health check: {Status} ...` | key health |
| 8136–8138 | Debug | `Key {Key} was rotated ...`, `Key {Key} is usable again ...`, `The cache of unwrap clients ... was cleared` | key version changes |
| 8150–8156 | Trace | `Key Vault operation ... (timeout ...)`, `Wrapped a {DekLength}-byte data key ...`, `SetSecret ...`, `GetSecret ...`, `Listed ...` | operation timing and detail; lengths only |

## Rate limiting

Each KMIP client rule and each Vault token has its own token bucket; KMIP and Vault use separate buckets.
Unauthenticated requests (an unmatched certificate, a missing or unknown token, an invalid Vault path) are bucketed by
remote address; an IPv6 address counts by its /64 network, so one host cannot get a bucket per address. All
unauthenticated requests of a protocol also share one global bucket of four times the rate and burst, so that a client
with many networks cannot multiply its allowance; clients with a valid token or certificate are not affected by it.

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
- Independently of the rate, a Vault token may have at most `Vault:MaxConcurrentRequestsPerToken` (default 32) requests
  in progress; a further one gets the same 429 (warning 4129).
- The Vault listener takes at most `Vault:MaxConnections` connections, `Vault:MaxConnectionsPerAddress` of them from
  one address (warnings 4126 and 4127).
- Changing the limit needs a restart.

## Configuration reload

These settings change without a restart:

| Area | Settings |
|---|---|
| KMIP | `CertificatePath`, `CertificateKeyPath` (the server certificate), `TrustedClientCaPaths`, `RevocationMode`, `ClientRules`, `CredentialPepperEnvironmentVariable`, `CredentialPepperFile` |
| Vault | `CertificatePath`, `CertificateKeyPath` (when the Vault API runs on HTTPS), `Tokens` |
| License | `KeyFile`. The license key is checked at start-up and after each reload, and when the key file changes (polled every 30 seconds); see events 7300 to 7305 |

Triggers:

- A configuration reload, for example saving an edited `appsettings.json`.
- A certificate, key, CA or credential pepper file replaced in place. These files are polled every 30 seconds by their last-write time.

The gateway waits one second for a burst of writes to settle, then builds the new settings and validates them exactly
as at start-up. If anything is wrong, nothing is applied, the running settings stay, and event 6002 lists the problems.
Two cases do not block the edit, so that a token or rule removed in it stops working at once even when the same edit
adds a namespace: a client rule or token for a namespace that the edit adds is left out until the restart (event
6030), and problems in settings that need a restart (ports, addresses, limits, the Vault URL, mounts) are reported
with event 6031. A rule or token for a namespace that is not configured at all is still an error.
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
online backup API, records it in the material database, then deletes this backend's oldest recorded backups beyond the
retention count. "Oldest" means recorded first, not the earliest date: each recorded backup gets the next sequence
number, so a backup made while the clock ran ahead is deleted in its turn and does not make each new backup the first
to go. Backups recorded by an earlier version count as older than every new one. Only backups the gateway recorded
are counted and deleted: a file copied or planted in the directory, whatever its name or date, cannot push out a real
backup, and other files are never deleted (event 6050 at Debug counts files that are named like backups but were not
recorded). Scheduled backups made by a version that did not record
them are no longer deleted automatically; remove them by hand once they are not needed. On Linux, new files are created
owner-only (0600, directories 0700).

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
- that every live object, KV version and Transit key version has its material record, not destroyed or pending
  deletion;
- with `--deep`, that every live material record decrypts and matches its MAC. This costs one KEK call per record.

Findings never contain key material, secret values or names. The check only reads. Its report counts the Transit key
documents (one per key generation, deleted ones included) and the Transit key versions next to the objects and KV
secrets; the summary line that `admin check` prints does not show these two counts yet.

| Code | Severity | Meaning |
|---|---|---|
| `ROOT_KEY_UNUSABLE` | error | the root key does not unwrap, is malformed, or does not match `RootKeyCheck`; nothing else is checked |
| `ROOT_KEY_MISSING` | error | the namespace has metadata but no root key document |
| `DOCUMENT_INTEGRITY` | error | a metadata document failed its MAC |
| `KEY_MISMATCH` | error | a document sits under the wrong key |
| `INDEX_MISMATCH` | error | stored index fields differ from the document; Locate or LIST may be wrong |
| `NAME_INDEX_MISSING`, `NAME_DANGLING`, `NAME_GENERATIONS`, `DUPLICATE_NAME` | error | name index problems |
| `MATERIAL_POINTER` | error | an object, KV version or Transit key version has no valid material pointer |
| `MATERIAL_MISSING` | error | a live object's material record is missing |
| `MATERIAL_DELETED` | error | a live object's material record is destroyed or scheduled for deletion |
| `MATERIAL_INTEGRITY` | error | `--deep`: a record does not decrypt or does not match |
| `KV_VERSIONS` | error | a KV container has duplicate or impossible versions |
| `TRANSIT_VERSIONS` | error | a Transit key document has duplicate versions or versions above its latest version |
| `MATERIAL_ORPHANED` | warning | a material record that no metadata refers to, for example from an interrupted request |
| `MATERIAL_LEFTOVER` | warning | a material record tagged as destroyed that no metadata refers to and whose deletion was never requested: a failed write left it and its purge failed. The reconciler requests its deletion within a day; nothing can read it |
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
Recovered; each KV secret with its versions; each Transit key with its versions and key type. What is lost: every
later change (activation, revocation, attribute and name changes), soft deletions, KV settings (`max_versions`,
`cas_required` and custom metadata return to defaults) and Transit key settings (`min_decryption_version`,
`min_encryption_version` and `deletion_allowed` return to defaults).
The rebuild report lists the recovered Transit keys; the summary line that `admin rebuild-metadata` prints does not count them yet.

`min_decryption_version` needs attention. It is back at 1, so a version you retired, for example after a compromise,
decrypts again. Every recovered Transit key with more than one version is listed under `Warnings` in the report and
logged as warning 1605. Before you switch to the rebuilt store, set `min_decryption_version` again for each key where you
had raised it (`POST transit/keys/<name>/config`).

Destroyed and pending-deletion records are skipped and do not come back, unless someone removes the tag in the store (see below). If two objects claim one name, the newest gets
it. The rebuild creates a new root key.

The rebuild trusts the material store. Every record it accepts decrypts under the KEK and is authentic, but nothing
outside the record says which of several competing records is right, so their contents decide: the newest object
keeps a contested name, the newest of several records of one object is used, the newest of several records of one KV
version or Transit key version is kept, and the highest KV or Transit
version found becomes current. Each such choice is logged as warning 1370, counted
in warning 1371 and listed under `Decisions` in the report, with the competing record IDs and the one taken.

Two kinds of access can bring back records that should stay gone:

- Whoever can write the material store and encrypt under the KEK can forge records with any contents, and they win these
  choices. Encrypting needs only the public key with an Azure RSA KEK (RSA-OAEP-256) and only `kms:Encrypt` with AWS KMS.
- Whoever can only write the material store, without any KEK right, can put back a genuine record that was purged (from a
  copy of the store), or remove the destroyed tag of a record. Such a record decrypts and verifies like any other. A
  destroyed key or KV version comes back, and an old record competes with the current one for its version.

What the rebuild detects: records that do not decrypt under the KEK, records whose header names another namespace or
record ID, descriptors with a version or generation the gateway never writes (all reported under
`FailedVerification`), and several records of one version with different material (reported under `Conflicts`). What it
cannot detect: whether a record was ever part of the metadata, whether it was purged or destroyed and then put back, and
which of two records of one version is the committed one when the clocks of the writing instances disagree.

Where the rebuild is part of your recovery plan, use an A256KW KEK on Azure (see [security.md](security.md)), keep
`kms:Encrypt` on the KEK to the gateway's role on AWS, keep write access to the material store to the gateway, and review
every decision in the report before you switch to the rebuilt store.

Why the newest KV or Transit record wins: a KV write, a Transit create or a rotate stores the new version's record first
and then writes the version list or key document. When that write fails (warning 1608 or 1606), the gateway first makes
sure that the write can no longer take effect later, and only then purges the record. If the purge fails, it tags the
record as destroyed, so the rebuild skips it, and the reconciler purges it later. When the gateway cannot tell whether the
write took effect, it keeps the record, and the reconciler decides once the metadata store answers again. A leftover
reaches a rebuild only when the gateway stopped before the reconciler settled it. The retry then has stored a second
record for the same version and committed that one. The retry's record is usually the newer one, and only it has
ciphertext under it. The creation times come from the clocks of the instances that wrote the records, so keep the clocks
of all instances in sync.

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
objects, destroyed KV versions and the versions of deleted Transit keys; if the backend was unavailable at destroy time,
it retries. The work is idempotent. The step `retire-transit` advances the retirement of the material records of deleted Transit
keys, as `retire-kv` does for KV (events 1593-1597 at Debug show each record). The steps `retire-kv` and `retire-transit`
also settle the material records that failed KV writes, Transit creates and rotations of this instance left behind: a
record whose write outcome was unknown, or whose purge failed (events 1612, 1614 and 1615 at Debug). This list is kept
in memory. After a restart, a record whose outcome was unknown is reported by `admin check` as `MATERIAL_ORPHANED`
(delete it after review), and a record that was already tagged as destroyed as `MATERIAL_LEFTOVER`. The step
`sweep-leftovers`, once after the start and then once a day per namespace, requests the deletion of every
`MATERIAL_LEFTOVER` record older than an hour, by the namespace's destroy policy (a purge with `Purge`, else the
backend's recovery window; events 1616 and 1617). It lists the material store and reads every document, and it does
nothing in a namespace where the consistency check finds errors (event 1618). It runs after the other steps and on its
own: if it fails (event 5006, for example when listing the material store fails) or is skipped, the other steps still run
in every cycle, and the sweep is tried again after an hour instead of a day (event 5016 at Debug). Logs: 5001 (`Reconciler abandoned ...`), 5003, 5004 and 5005 (`Reconciler advanced
the material retirement ...` of objects, of KV versions and of Transit key versions), 5002 (`Reconciler failed in
namespace ...`).

On AWS, tagging a record destroyed needs the `secretsmanager:UpdateSecretVersionStage` permission.

For Vault, destroying versions and deleting metadata need the same permission and `AllowDestroy`. Soft delete and
undelete need only `Lifecycle`. Deleting a Transit key needs both too, and the key's `deletion_allowed`; all its
versions are destroyed under the destroy policy, like the versions of a deleted KV secret.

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
