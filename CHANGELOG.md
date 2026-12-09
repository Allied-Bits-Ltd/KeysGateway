# Changelog

All notable changes to KeysGateway are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html): the public API of the NuGet packages, the configuration
format, the command line, and the KMIP and Vault behaviour clients rely on are the compatibility surface.

A release is made from a version heading below (`## [x.y.z] - yyyy-mm-dd`); the release workflow refuses a tag that
has no matching heading and uses that section as the release notes.

## [Unreleased]

The first release will be 1.0.0.

### Added

- KMIP server: KMIP 1.0–1.4 and 2.0 over TTLV, with mutual TLS.
- Vault-compatible KV v2 API, with the `sys` calls that Vault clients make.
- AWS backend: KMS key protector and Secrets Manager material store.
- Azure backend: Key Vault key protector and Key Vault secrets material store.
- SQLite metadata and material stores, and a development key protector (refused in Production mode).
- Envelope encryption under a per-namespace key-encryption key, and signed metadata, so tampering with a store is
  detected.
- Namespaces, client-certificate and token authentication, and permission rules.
- Health endpoint; command line for peppers, tokens and KMIP credentials; admin commands to check, back up and
  rebuild metadata; a server container image.
- User guide.
- Localizable messages: logs, errors, health problems, configuration errors and command output come from
  translation files (English built in), selected with `Localization:Culture`; texts sent to KMIP and Vault clients
  stay English unless `Localization:LocalizeProtocolMessages` is on.
- German translation of all messages, including the `admin`, `token`, `pepper` and `kmip-credential` command output:
  set `Localization:Culture` to `de` or a regional culture such as `de-AT` or `de-CH`.
- Debug and Trace logging in every module. `Debug` shows operators what the gateway decided and why: the client rule
  or token that matched, the namespace, backend and key used, cache hits and misses, refusals with their reason,
  backend calls with outcome and duration, and the effective configuration at start-up. `Trace` adds KMIP message
  structure, request routing, SQL operations by name and cloud request details for developers. No level logs key
  material, secret values, tokens, passwords or credentials. The events are listed in the operations guide.
- Optional syslog output (`Logging:Syslog`, off by default): RFC 5424 over UDP, TCP with octet counting, or TLS
  (RFC 5425, server certificate always validated), or the local syslog socket. It has its own level filters and a
  configurable facility.
- Events logged during start-up, before the logging providers exist, are held and written once they start (event
  5304 reports any that were dropped).
- Optional rolling log file (`Logging:File`, off until `Path` is set): text or JSON lines, rolled over at a size limit
  with a configurable number of old files kept, owner-only on Linux and macOS. A failed write never stops the gateway
  (events 5305–5307). A relative path is resolved against the content root.
- `Logging:EventLog:SourceName` sets the Windows Event Log source.
- `Kmip:IdleTimeoutSeconds` (default 120, 0 turns it off) sets how long a KMIP connection may wait for its next
  request. The MySQL KMIP keyring keeps one connection open and does not reconnect before a request, so it needs 0 or
  a longer value.
- End-to-end tests with Percona Server for MySQL 8.4 (KMIP and Vault keyrings) and Percona Server for MongoDB 8.0
  (KMIP and Vault encryption at rest), in `interop/mysql` and `interop/mongodb`, and client setup for both in the
  user guide.

### Changed

- The KMIP idle timeout was fixed at 120 seconds; it is now configurable (see above).
- The SQLite material store uses the configured busy timeout; it always waited 5 seconds for a locked database.
- The Windows Event Log source is `KeysGateway` (it was `.NET Runtime` in a console and `KeysGateway.Server` as a
  service). Register it once as an administrator; the installer does.
- The syslog output sends its queued messages when the server stops; they could be lost before.
- `TtlvItem` accessors throw `TtlvWrongTypeException`, a new public type derived from `InvalidOperationException`
  that carries the tag and the actual and expected types. `TtlvFormatException` has a new `Tag` property.
