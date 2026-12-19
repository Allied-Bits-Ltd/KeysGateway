# KeysGateway: notes for developers and AI assistants

Read [CONTRIBUTING.md](CONTRIBUTING.md) first; its ground rules apply to everything below. This file says how to
write logging, so that every module logs the same way.

## Logging

The goal: from the log of a remote server alone, support staff (at `Debug`) and developers (at `Trace`) can tell
what happened and why, without a debugger and without asking for more data. Every new code path that makes a
decision, refuses something, or calls a backend or the network needs log events.

### Never log secrets

At no level, `Trace` included, may a log event contain key material, wrapped keys, KV secret data, tokens, token
hashes, passwords, peppers, cloud credentials, or a part, prefix, hash or encoding of any of them.

- Log a **length** instead (`32-byte data key`, `489-byte record`).
- **Identifiers are fine:** object IDs, namespace names, KV paths, principal and rule names, key IDs and ARNs,
  certificate subjects and thumbprints, configuration paths, SQL statement names.
- **One deliberate exception:** the root-key check value (event 1010, `RootKeyCheck`). It is an HKDF output of the root
  key under its own label, reveals nothing usable about the key, and is what an operator must copy into the
  configuration to pin the root key.
- **Exceptions from cloud SDKs** can embed raw requests and responses. Log the exception type, the HTTP status and
  the service error code, never the SDK exception's message or the exception object itself.
- The same rule applies to exception messages, test output and configuration examples (use placeholders).

### Levels

| Level | Audience | What to log |
|---|---|---|
| `Information`, `Warning`, `Error`, `Critical` | everyone | what happened and what needs attention: lifecycle, audit, refusals an operator must act on, failures |
| `Debug` | operators | what the gateway decided and why: the client rule or token that matched, the namespace, backend and key used, cache hits and misses, each refusal with its reason, each backend call with its outcome and duration, reconciler, readiness and reload steps, the effective configuration at start-up |
| `Trace` | developers | internal flow: protocol message structure (tag names, types, lengths), request routing, SQL operations by statement name, cloud request and response fields (never secret values), retries, timings, state changes |

`Debug` must not contain what is useless to a user of the server; internal detail goes to `Trace`.

- **Refusals:** log the reason as a short code or a clear phrase (`context-mismatch`, `other-key`), never only
  "failed".
- **Backend and network calls:** log the operation, the target (key ID, path, host), the outcome and the duration.
- **Durations:** measure with `Stopwatch.GetTimestamp()` and `Stopwatch.GetElapsedTime(start)`, and log
  milliseconds as a `double` rounded to two decimals.
- **Expensive arguments** (joined lists, message summaries): build them only inside
  `if (logger.IsEnabled(LogLevel.Trace))` (or `Debug`).

### Messages, event IDs and the generator

Log messages are not written in C#. Each project keeps them in `src/<Project>/Translations/<Set>.arb`, and the source
generator turns them into `ILogger` extension methods. The full rules are in
[Localization](docs/guide/localization.md#writing-messages-for-contributors). In short:

```json
"LogKmipHandshakeFailed": "KMIP TLS handshake from {Remote} failed: {Reason}",
"@LogKmipHandshakeFailed": {
  "x-log-level": "Warning",
  "x-log-event-id": 3003,
  "x-log-event-name": "LogHandshakeFailed",
  "placeholders": { "Remote": { "type": "String" }, "Reason": { "type": "String" } }
}
```

- Keys start with `Log`. The call is `logger.LogKmipHandshakeFailed(remote, reason)`.
- Placeholder types: `String` (the default), `int` and `long` for counts, sizes and offsets, `double` or `num` for
  durations, and `bool`.
- Event IDs come from the project's range in [Operations](docs/guide/operations.md#logs-and-event-ids): Core
  1000–1999, KMIP 2000–3999, Vault 4000–4999, Server 5000–6999, Abstractions 7000–7099, Storage.Sql 7100–7199,
  Storage.Sqlite 7200–7299, Licensing 7300–7399, AWS 8000–8099, Azure 8100–8199, audit (Core) 9000–9099. `LocalizationTests` checks the range and that each ID is unique.
- Add every new event to [operations.md](docs/guide/operations.md): to the event table for Information and above,
  to the "Debug and Trace events" tables for the rest.
- Configuration paths, codes and identifiers go into placeholders, never into the translated text.
- Protocol text that must not change stays in code, marked `// fixed text: <reason>`. A file whose literals are not
  messages (SQL, wire formats) starts with `// fixed-text file: <reason>`.

### Getting a logger into a component

- A class built from options gets `public ILogger Logger { get; init; } = NullLogger.Instance;`, on the class or on
  its options type. A store may take an optional `ILogger` constructor parameter instead (`ILogger? logger = null`).
  In these library components the logger is never required: library users and tests must be able to leave it out.
- Services that the server creates for the host (`KvService`, `ManagedObjectService`, `KmipEngine`,
  `KmipTlsListener`, `ReadinessMonitor` and the like) take an `ILogger<T>` constructor parameter instead. Tests pass
  `NullLogger<T>.Instance` or a `CollectingLoggerFactory` logger.
- The server sets these from its `ILoggerFactory` in `GatewayComposer` and `BackendFactory`. The category is the class
  name.
- Components built at start-up, before the host exists, get their loggers from the `DeferredLoggerFactory`, which
  holds their events and writes them once the logging outputs start. It holds a limited number; any beyond that are
  counted and reported as one warning. A replayed event carries the time of the replay, so put a time in the message
  if it matters.
- Pass the logger on to the helpers a component uses, so that their events carry the component's category.

### Logging outputs (providers)

The server's own outputs live in `src/KeysGateway.Server/Logging`: syslog, the rolling log file and the Event Log
source. A new output follows the same rules:

- No third-party logging library; .NET and ASP.NET Core only.
- Logging never blocks the caller. Use a bounded queue with one background writer. When the queue is full, drop the
  oldest messages and report how many once the output works again.
- A failing output never stops the gateway, and its writer never logs about itself through `ILogger`. Report on
  standard error, once per outage, and through the other outputs once the host has started.
- Register the provider through a factory (`AddSingleton<ILoggerProvider>(_ => provider)`). The container then
  disposes it at shutdown, and the provider writes what is still queued. The container never disposes an instance
  registered as it is.
- Files are owner-only on Linux and macOS (0700 directories, 0600 files); use `OwnerOnlyFiles`.
- Never weaken TLS certificate validation for a network output.
- Settings live under `Logging:<Output>`, with `[ProviderAlias("<Output>")]` so that the standard
  `Logging:<Output>:LogLevel` filters apply. Invalid settings are configuration errors at start-up.

### Tests

Each new event needs a test that makes it happen. Use `CollectingLoggerFactory` from `KeysGateway.TestUtilities`:

- Assert the event ID, the level and the fields that matter (the reason, the path, the status).
- Assert that the scenario's secrets are absent from every entry: the value itself, its Base64 and hex forms, and a
  prefix of any ciphertext.
- Make refusal and failure events happen for real (a held database lock, a disabled key in a fake, a timed-out
  connection) rather than calling the log method directly.
- For an output, also test that queued messages are written when the host stops, through the same registration the
  server uses.

### Before you commit

- `dotnet build KeysGateway.slnx --no-incremental` reports 0 warnings.
- `dotnet test` passes, `LocalizationTests` included.
- The operations guide lists the new events, and `CHANGELOG.md` has an entry under `Unreleased` for user-visible
  changes.
