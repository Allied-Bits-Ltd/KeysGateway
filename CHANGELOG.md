# Changelog

All notable changes to KeysGateway are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html): the public API of the NuGet packages, the configuration
format, the command line, and the KMIP and Vault behaviour clients rely on are the compatibility surface.

A release is made from a version heading below (`## [x.y.z] - yyyy-mm-dd`); the release workflow refuses a tag that
has no matching heading and uses that section as the release notes.

## [Unreleased]

### Added

- Tested clients: MariaDB (`hashicorp_key_management` plugin, Vault KV v2), Ceph RADOS Gateway SSE-KMS (KMIP and Vault KV v2),
  and the Terraform Vault provider,
  consul-template, Ansible `community.hashi_vault` and the Argo CD Vault Plugin with a static token. Each has an
  end-to-end test under `interop/` and a section in the clients guide. The limitations guide lists what was not tested
  or cannot work (MinIO KES needs AppRole; the Terraform provider needs `skip_child_token = true`).

## [1.0.0] - 2026-12-13

The first release.

### Added

- KMIP server: KMIP 1.0–1.4 and 2.0 over TTLV, with mutual TLS.
- Vault-compatible KV v2 API, with the `sys` calls that Vault clients make.
- Vault-compatible API: a Transit secrets engine. A `Vault:Mounts` entry with `Type: Transit` serves `aes256-gcm96` keys
  with versions: `encrypt`, `decrypt`, `rewrap` and `datakey` (single and batch), and key create, read, list, rotate,
  config and delete. Requests and answers follow Vault's, and the differences are listed in the limitations guide. Tested
  with the `vault` and `bao` CLIs, hvac, VaultSharp, Spring Vault, the vault-kubernetes-kms plugin with Kubernetes KMS v2,
  and Confluent client-side field encryption.
- New permissions `Encrypt` and `Decrypt` (`rewrap` needs both), and `TransitClient`, a preset of `Encrypt`, `Decrypt` and
  `ReadMetadata`.
- Operations: Transit events 1500-1599 (core) and 4200-4299 (Vault API), the Transit operation classes in metrics and
  audit events, the `retire-transit` reconciler step, and Transit keys in `admin check` and `admin rebuild-metadata`.
- Vault-compatible API: `Vault:Mounts` entries take a `Type` (`Kv`, the default, or `Transit`) and a `Description`;
  `sys/mounts` lists Transit mounts with the type `transit`. Two mounts of one namespace may not share a path, whatever
  their types.
- Vault-compatible API: `Cache:TransitKeyTtl` (default 15 minutes, 0 to 24 hours) and `Cache:TransitKeyCapacity`
  (default 10,000, 0 to 1,000,000) set the cache of unwrapped Transit key versions.
- Vault-compatible API: `auth/token/renew-self` answers like `lookup-self` (the tokens are configured, so there is
  nothing to renew).
- AWS backend: KMS key protector and Secrets Manager material store.
- Azure backend: Key Vault key protector and Key Vault secrets material store.
- SQLite metadata and material stores, and a development key protector (refused in Production mode).
- Envelope encryption under a per-namespace key-encryption key, and signed metadata, so tampering with a store is
  detected.
- Namespaces, client-certificate and token authentication, and permission rules.
- Health endpoint; command line for peppers, tokens and KMIP credentials; admin commands to check, back up and
  rebuild metadata; a server container image.
- `config init` writes a starter configuration from non-secret inputs, and `config validate` checks a configuration
  offline with the checks of the server's start-up that need no database, store or network.
- User guide.
- Localizable messages: logs, errors, health problems, configuration errors and command output come from
  translation files (English built in), selected with `Localization:Culture`; texts sent to KMIP and Vault clients
  stay English unless `Localization:LocalizeProtocolMessages` is on.
- The token pepper can be read from a file (`Vault:TokenPepperFile`, `Kmip:CredentialPepperFile`) instead of an
  environment variable; `pepper create --out <file>` writes a new file (owner-only on Linux and Unix; on Windows it
  inherits the ACL of its folder), and `token create` and `kmip-credential create` accept `--pepper-file <file>`.
- Release packages, built by `setup/build.ps1` for `win-x64`, `win-arm64`, `linux-x64` and `linux-arm64`: self-contained
  XCOPY packages (`.zip`, `.tar.gz`) with `run.cmd` / `run.sh` launchers, and `SHA256SUMS`.
- Windows installer (`setup.exe`, Inno Setup): installs the service `KeysGateway` under `NT SERVICE\KeysGateway`, restricts
  the configuration, log and data folders, adds the firewall rule and the Event Log source, creates the token pepper
  and a starter configuration, and supports silent installation (`/DIR`, `/DATADIR`, `/CONFIG`, `/PEPPERFILE`,
  `/NOFIREWALL`, `/NOSTART`, `/PURGECONFIG`, `/LANG`). Upgrade and repair keep the configuration and data;
  uninstalling never deletes the data directory.
- Linux `.deb` and `.rpm` packages with a hardened systemd unit and a `keysgateway` command wrapper, and `install.sh` and
  `uninstall.sh` for Debian, Ubuntu and RHEL-family distributions (systemd 248 or later; `install.sh` checks it, the
  packages do not).
- Installer translations (English and German).
- Build documentation and the signing scripts: Authenticode for Windows files; detached OpenPGP signatures for the Linux
  packages and checksums, made with the KeysGateway release key, which is certified by the Allied Bits master key.
- Guide pages on installation and on building the packages.
- The installers ask which license applies to the use of KeysGateway: noncommercial use (PolyForm Noncommercial
  License), commercial evaluation (PolyForm Free Trial License), or a purchased Internal Server or Public Server license.
  The Windows installer and `install.sh` show the text of the chosen license and ask for its acceptance; a silent
  installation names it with `/LICENSE=<type>` or `--license <type>`, which counts as accepting it, and refuses to run
  without it. Every package contains the texts of the two commercial licenses (`LICENSE-Commercial-Internal-Server.md`
  and `LICENSE-Commercial-Public-Server.md`) next to `LICENSE.md`.
- `KeysGateway.Server cert create` makes a certificate authority, a server certificate and a client certificate
  (ECDSA P-256, PEM files) for trials. The Windows installer and `install.sh` offer it where they ask for certificates, and
  use the files in the configuration.
- Every package contains the user guide (`docs/` in the XCOPY package and the Windows program folder,
  `/usr/share/doc/keysgateway/guide` on Linux) and links to the guide of its version online: in `README.txt`, on the
  last page of the Windows installer and in its uninstall entry, in the package descriptions and in `install.sh`.
- German translation of all messages, including the `admin`, `config`, `token`, `pepper` and `kmip-credential` command
  output and the comments of the starter configuration that `config init` writes:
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

- Relative paths in the configuration resolve against the content root (`--contentRoot`), not the current directory.
- The readiness checks run every `Health:Interval` even when no health endpoint is served (a KMIP-only gateway
  without `Health:Url`, or `Health:Enabled` set to `false`). Before, such a gateway checked its KEKs only at start-up,
  so it kept wrapping new keys locally with an Azure RSA KEK that had since been disabled or deleted, and it did not
  pick up a rotated Azure KEK until restart.
- A relative `--contentRoot` is resolved against the application directory, as the .NET host does, when the language
  setting is read; it was resolved against the current directory, so the language could come from another file.
- Owner-only directories that the gateway creates (for the pepper file, databases and backups) create every missing
  parent directory with mode 0700 on Linux and macOS; parents were left at the default 0755.
- The KMIP idle timeout was fixed at 120 seconds; it is now configurable (see above).
- The SQLite material store uses the configured busy timeout; it always waited 5 seconds for a locked database.
- The Windows Event Log source is `KeysGateway` (it was `.NET Runtime` in a console and `KeysGateway.Server` as a
  service). Register it once as an administrator; the installer does.
- The syslog output sends its queued messages when the server stops; they could be lost before.
- `TtlvItem` accessors throw `TtlvWrongTypeException`, a new public type derived from `InvalidOperationException`
  that carries the tag and the actual and expected types. `TtlvFormatException` has a new `Tag` property.
