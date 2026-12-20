# Changelog

All notable changes to KeysGateway are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html): the public API of the NuGet packages, the configuration
format, the command line, and the KMIP and Vault behaviour clients rely on are the compatibility surface.

A release is made from a version heading below (`## [x.y.z] - yyyy-mm-dd`); the release workflow refuses a tag that
has no matching heading and uses that section as the release notes.

## [Unreleased]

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
  `sys/mounts` lists Transit mounts with the type `transit`. No two mounts may share a path, whatever their
  types and namespaces.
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
- Tested clients: MariaDB (`hashicorp_key_management` plugin, Vault KV v2), Ceph RADOS Gateway SSE-KMS (KMIP and Vault KV v2),
  and the Terraform Vault provider,
  consul-template, Ansible `community.hashi_vault` and the Argo CD Vault Plugin with a static token. Each has an
  end-to-end test under `interop/` and a section in the clients guide. The limitations guide lists what was not tested
  or cannot work (MinIO KES needs AppRole; the Terraform provider needs `skip_child_token = true`).
- License keys. The Internal Server and Public Server licenses are backed by a signed license key, checked with
  `AlliedBits.LicenseKeyLib` against the production root that is compiled in. The server only reports the license:
  nothing is enforced, and it always starts.
- Windows installer: a "License key" page for the Internal Server and Public Server licenses (paste the key or load it
  from a file; keep or replace an installed key on an upgrade; a refused key says why and offers another key, another
  license or cancel), the silent switch `/LICENSEKEYFILE=<file>`, and the key stored as `config\license.key`. A replaced
  key, or a key left behind when you switch to the Noncommercial or Free Trial license, is renamed to `license.key.old`.
- Linux installer: the same for `install.sh` (a menu to give a key file or paste the key, `--license-key-file <file|->`,
  the key stored as `/etc/keysgateway/license.key`, `root:keysgateway` 0640, and `license.key.old`). The check runs
  before the package is installed; the script installs the OpenSSL library that it needs first (`--no-deps` stops and
  names the package instead). Both installers also check an installed key on an upgrade.
- At start-up, and again whenever the configuration or the key file changes, the server logs which license it runs
  under (events 7300 to 7305, Debug and Trace details 7310 to 7313 and 6070, warnings 6071 and 6072 when a check fails
  unexpectedly), or that there is no key: "No license key found. The product may be used only for evaluation or under a
  non-commercial license".
- `KeysGateway.Server license check` (on Linux `keysgateway license check`) checks the key file and shows what it
  grants; exit codes 0 valid, 1 no key, 2 usage error, 3 refused or unreadable.
- The setting `License:KeyFile` names the key file for deployments without the installers; the default is
  `license.key` in the content root, next to `appsettings.json`. It can be changed while the server runs.
- Event ID range 7300 to 7399 for the new project `KeysGateway.Licensing`.
- Self-built container images need `--build-arg RELEASE_DATE=<yyyy-MM-dd>` (the UTC date of the
  commit), because the release date is compiled into the license check; the Docker build fails without it. Other builds
  take the date from the HEAD commit or from `-p:KeysGatewayReleaseDate`, and fail when neither is available.
- A silent installation with the `internal` or `public` license needs a key file
  (`/LICENSEKEYFILE=<file>` on Windows, `--license-key-file <file>` on Linux), unless an upgrade finds an installed key
  that covers the new build. A silent installation that does not give one, or gives a refused key, fails before it
  changes anything. Installations with `noncommercial` or `trial` need none, and neither do the XCOPY package, a
  package installed directly and the container image, which never ask for a key.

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
- The audit line format (see above). Parsers that relied on the field order must be updated.
- `Vault:MaxConnections` (default 1024) bounds the connections of the Vault API and the health endpoint; request
  headers must arrive within 10 seconds and idle keep-alive connections close after 30 seconds.
- Configuration values that do not convert to their setting's type are configuration errors at start-up (exit code 1)
  and refused edits at reload (event 6002), instead of stopping the gateway. A background service that fails now ends
  the process with exit code 70 (1 stays the code for an invalid configuration), so systemd and the Windows service
  recovery actions restart it.
- Permissions, write policies and revocation modes must be given by name; empty or duplicate token, rule and mount
  names, duplicate token hashes and token mounts that are not configured are refused. `Health:Url` must not use port 0.
- KMIP: Object Groups are limited to 64 per object; AES keys must be 16, 24 or 32 bytes; a Symmetric Key cannot carry
  an asymmetric algorithm; client attribute names starting with `x-kg-` in any case, or with `y-`, are refused.
- Vault: a non-zero `delete_version_after`, an empty version list for `delete`/`undelete`, and a PATCH without
  `options.cas` where check-and-set is required get 400; a request whose client went away is audited as `cancelled`.
- Pepper files larger than 64 KiB are refused, and on Linux and macOS a pepper file readable by its group or others
  gives a start-up warning.
- Development mode is reported as a start-up warning. Backup retention ignores backup names dated in the future.
  Unexpected exceptions in health and readiness checks are reported as failed checks (event 5203) instead of stopping
  the check loop.
- The Windows firewall rule no longer applies on Public networks; the installer's `/FIREWALLPUBLIC` switch (helper
  `-FirewallPublic`) adds them, and an upgrade narrows an existing rule unless it is given.
- Admin commands also log to syslog and the Event Log, never to the gateway's own log file; their start and outcome
  (events 5380, 5381) are Information events.
- A SQLite store that cannot be opened is reported with the SQLite error code and description instead of crashing
  start-up. A busy or locked database, an I/O error or an unexpected start-up exception exits with code 75, which
  systemd and the Windows recovery actions restart; configuration errors keep exit code 1. Event 6033 logs the start-up
  failure through the configured outputs.
- Vault audit records and metrics name the operation by the mount that routes the request; a path under no configured
  mount is `kv-unknown`.
- `Vault:MaxConnections` no longer covers a separate `Health:Url` listener, which has its own limits (256 connections,
  16 per address).
- Scheduled SqliteMaterial backups are recorded in the material database, and retention counts and deletes only
  recorded backups.
- Event 1007 says that the material could not be deleted (it is a deletion with the recovery window, not a purge).
- When every connected network is a Public network, the Windows installer says that its firewall rule does not apply
  and points to `/FIREWALLPUBLIC`.
- `build-manifest.json` lists the runtime and apphost packs of the build. CI and the release build install the .NET SDK
  named in `global.json`.
- The Vault audit trail reports refusals it left out once the 10-second window ends, with the next request of any
  client.
- Event 1008 (a refused deletion) is a warning once per object and process; repeats are Debug event 1372. Objects
  stored with more than 64 Object Groups or with `y-` or `x-KG-` attributes still load and can drop them, but cannot
  add more.

### Security

Fixes from the security review before the first release.

- The reconciler no longer abandons and purges a committed key whose index rows were changed to `Provisional` by
  someone with write access to the metadata store; it acts only on the verified document and logs event 1005. A
  document that fails verification no longer stops the reconciler (event 1006).
  The material of abandoned registrations is deleted with the backend's recovery window instead of being purged.
- AWS SDK exceptions are no longer attached to the gateway's exceptions, and KMIP event 2004 no longer writes the
  exception object, so no SDK message or response text reaches the log outputs. Event 2004 now carries the gateway's
  own reason.
- Vault: `X-Vault-Wrap-TTL` and `X-Vault-Wrap-Format` are refused with 400 instead of being ignored (the plain secret
  was returned where the client asked for a wrapping token), on KV and Transit paths alike.
- Transit: `associated_data` and `padding_scheme` in a `batch_input` item are refused like the same fields in the body;
  they were ignored, so a batch encrypt with associated data answered 200 with a ciphertext not bound to it.
- Transit: the audit outcome of an encrypt or decrypt batch comes from its items, not from the status that
  `partial_failure_response_code` chose (a batch that returned plaintexts could be audited as `rate_limited` and
  throttled). The detail names the status and the item counts. Statuses below 200 are no longer accepted.
- The `.deb` payload check before signing also requires the owner names `root`/`root`; it compared only the numeric
  owners, and dpkg applies the names when they exist on the target system.
- Vault: a token reaches a Transit mount only when its `Mounts` list names it; an empty list covers the namespace's KV
  mounts only. A token made for KV (a pg_tde token can create objects) could create unlimited Transit keys, each with a
  KMS wrap and a material record, or rotate them with `Lifecycle`. Name the Transit mounts in the tokens that use them.
- Transit requests count against the token's `Vault:MaxConcurrentRequestsPerToken`, and their bodies are read into a
  buffer that grows with the bytes received instead of one sized by `Content-Length`.
- Transit: request bodies are parsed in place in their zeroed buffer, and Base64 plaintext and context are decoded
  without string copies. Encrypt, decrypt and rewrap check the token's permission and the 1,000-item limit before any
  item is read (Debug events 4204, 4205). Creating a key whose name Vault would not accept answers 404 `unsupported
  path`, and encrypt does not auto-create one (event 4206); existing keys with such names still work.
- Transit: decrypted plaintext is written straight into pinned memory, and the key cache zeroes expired entries every
  quarter of `Cache:TransitKeyTtl` (at most 1.25 × the TTL in memory; event 1607) without scanning all entries at
  capacity. A key is found in a few reads however often its name was deleted and created again.
- KV and Transit: when writing a secret's version list or a key document fails, the new version's material record is
  purged unless the write took effect (warnings 1608, 1606). `admin rebuild-metadata` keeps the newest of several
  records of one KV or Transit version (the one a retry committed), names the Transit keys whose
  `min_decryption_version` was reset (warning 1605, a `Warnings` list in the report, exit code 3).
- KMIP: failed TLS handshakes (3003), connections refused at a limit (3007) and connections that time out (3004) are
  logged once per client address and 10 seconds, with the rest counted in events 3130, 3131 and 3133. On KMIP and the Vault API, beyond 100 client addresses
  in 10 seconds further addresses share one warning or audit event, shown as `(many clients)`.
- KMIP: a reload that changes the client rules, trusted client CAs or revocation mode forgets the known client
  addresses that may use the reserved handshake slots (event 3132). The 5-second ClientHello timeout covers the whole
  ClientHello, however many TLS records it is split into.
- A listener that cannot start (a port in use) no longer crashes the gateway with an unhandled exception: event 6060
  (Critical), one line on standard error, exit code 75, or 1 when the port may not be bound at all. A background service
  ended by an unexpected cancellation exits with 70 (event 6062) instead of 0. The systemd unit sets `LimitCORE=0`.
- Scheduled SQLite backup retention keeps the backups recorded last, not those with the latest date (event 7228 when an
  existing database is upgraded).
- Windows guide and XCOPY README: new folders are locked before ownership is taken of anything in them.
- Signing builds also refuse a checkout or artifacts folder, and Docker CLI plug-in folders, that other local accounts
  can create or write to; files marked skip-worktree or assume-unchanged; and `-VersionOverride`. The build manifest
  records the repository root's SDK. The rights check no longer reports create-only rights inherited from folders above
  a program.
- KV and Transit: after a metadata write fails, the new version's material record is purged only once the write can no
  longer take effect (a fence on the document); otherwise the reconciler settles it. A failed Transit create or first
  KV write whose document is still missing is completed by the gateway (outcome `committed`). An unused record that
  cannot be purged is tagged as destroyed, so `admin rebuild-metadata` skips it (events 1609-1615).
- `admin rebuild-metadata` refuses records whose KV version, Transit version or Transit generation is outside what the
  gateway writes; Transit rotation stops at version 1000 and KV writes at version 1,073,741,824. The documentation says
  that putting back a purged record or removing a destroyed tag needs write access to the material store but no KEK.
- The Transit key cache and the plaintext cache measure entry age on a monotonic clock.
- Vault: a token without the permission an endpoint needs is refused (403) before its request body is read (events
  4204, 4207).
- KMIP: a ClientHello larger than 16 KiB, or spread over more than 32 KiB of records, is refused at once (3003).
  Connections without a client certificate (library use) log 3002 and 3006 once per address and 10 seconds (3134,
  3135). A client hidden in a `(many clients)` record is named when it is refused again in a later interval.
- A background service that fails during start-up, or a stop signal during start-up, ends the gateway with exit code
  70 or 0 (event 6063) instead of an unhandled exception. Two processes opening an earlier SQLite material database at
  once no longer fail. The effective-configuration log shows an empty token `Mounts` list as all KV mounts.
- Signing builds count the right to create files on every folder above the checkout and the artifacts folder (MSBuild,
  NuGet and dotnet read files from there), check these folders again right before each signing step, follow links when
  checking build tools, check every folder below dotnet, and check the Docker configuration. Empty root
  `Directory.Build.targets` and `Directory.Build.rsp` end MSBuild's upward search; the publish passes
  `-noAutoResponse`; `nuget.config` clears fallback package folders; signing builds pin `NUGET_PACKAGES`.
- The Windows uninstaller ends any process still running as the service account before it deletes the configuration
  and logs. The Windows deployment and XCOPY instructions create folders already locked, with absolute paths, and stop
  at the first error.
- A material record left by a failed write that was tagged as destroyed because its purge failed is no longer lost
  after a restart: `admin check` reports it as `MATERIAL_LEFTOVER`, and the reconciler requests its deletion by the
  destroy policy once after the start and then daily (step `sweep-leftovers`, events 1616-1619). The sweep runs after
  the other reconciler steps and on its own, so a failing sweep (for example a material store whose listing fails)
  never holds up the retirement of destroyed objects, KV versions or Transit key versions (event 5006); a sweep that
  failed or was skipped because of check errors is tried again after an hour (event 5016).
- When an unexpected error stops the reconciler while it settles the material records left by failed writes, the
  records it has not settled yet wait for its next run; before, they were dropped from its list and never purged.
- Transit: `partial_failure_response_code` 204, 205 and 304 are ignored like other invalid values (the status stays
  400); these statuses cannot carry the batch results, so the connection was aborted while the audit recorded success.
  `datakey` refuses a non-empty `associated_data` like encrypt and decrypt; it was ignored.
- Vault: a request whose client goes away once the gateway has done it and is sending the answer (a decrypt whose
  plaintext was sent) is audited with its own outcome instead of `cancelled`.
- A stop signal during start-up ends the gateway with exit code 0 also when background services had already started;
  their cancellation by the stop was taken for a failure (event 6062, exit code 70).
- Scheduled SQLite backups are pruned also when `BackupDirectory` ends with a path separator; before, no backup was
  ever deleted, and copies of purged and destroyed keys stayed in them.
- Linux packaging on Windows names a `tar.exe` without xz support and says where to get one; the rpm check refuses a
  header tag that appears twice.
- Signing builds check every file and folder in the checkout and the artifacts folder, not only the folders
  themselves: each must belong to SYSTEM, Administrators, TrustedInstaller or the build account and give no other
  account write access, before the build and again before each signing step. A program from a Git for Windows or MSYS2
  installation (git, ssh, bsdtar) gets its whole installation checked, as `dotnet` does, and a `.globalconfig` in a
  folder above the checkout is refused. A checked tool folder is not walked again within one build (it was walked
  again after each re-import of the build module), unless its root changes.
- The `.deb` check requires the entries of the control archive (the maintainer scripts) to be owned by root, as those
  of the data archive. `KEYSGATEWAY_BSDTAR` names the bsdtar that checks the Linux packages, so that MSYS2's `usr\bin`
  (with its gpg, ssh and scp) need not be on `PATH`.
- Windows uninstaller: a process of the service account is ended through a handle opened before its account is checked
  again, so a reused process ID never ends another process; a configuration or log folder that purging keeps (a
  process could not be ended, or a link) is now shown in a message, not only written to the log.
- Windows uninstaller: runs the installed helper instead of a copy in the temporary folder, and purging the
  configuration and logs never follows a folder replaced by a link while it is deleted.
- The user guide and the XCOPY README now set protected permissions on the Windows configuration, data and package
  folders; the inherited permissions let every local user read the private keys and add a configuration file.
- Kestrel's own endpoint settings (`Kestrel:Endpoints`, `Kestrel:EndpointDefaults`, `Kestrel:Certificates`),
  `preferHostingUrls` and `ASPNETCORE_FORWARDEDHEADERS_ENABLED` are refused at start-up, and Kestrel no longer reads its
  configuration section, so no listener outside `Vault:Url` and `Health:Url` can serve the Vault API.
- AWS: the KMS and Secrets Manager clients ignore `AWS_ENDPOINT_URL*` and `endpoint_url`. The KMS key is resolved to its
  ARN once and every wrap uses that ARN; a wrap answered with another key is discarded (event 8036), and readiness
  reports Unsafe when an alias is moved (event 8037). Access denied on the start-up check is Unsafe, as on Azure.
- KMIP listener: silent connections are closed after 5 seconds without a ClientHello, the handshake pool holds 256
  connections, IPv6 sources count per /64, and certificates that match no client rule no longer take connection slots.
  An accept error no longer stops the listener (event 3013).
- Audit lines: `outcome` and `detail` come first, values with spaces, `=`, quotes or control characters are quoted and
  escaped, long values are cut, and KMIP records only well-formed object identifiers, so clients cannot forge or
  inflate audit fields. Refusals without a token and rate-limited requests are recorded once per client and 10 seconds
  with a count; invalid Vault paths are rate limited.
- The plaintext cache zeroes expired entries on a timer; both caches are bounded in bytes (64 MiB) and do not cache
  records over 64 KiB; a read that overlaps a Destroy no longer puts the record back.
- Destroy no longer records material as gone when the backend refused the deletion (Azure purge protection now reports
  the recovery date, event 8120; refused AWS deletions are retried, event 1008). One failing object no longer stops the
  retirement of the others.
- The Windows uninstaller and setup helper refuse planted temporary files and folders created by another account during
  setup. The signing script no longer prints the signing command's output. A repository `nuget.config` limits package
  sources to nuget.org. The signing script refuses a signing command, and the build an Inno Setup compiler, that other
  local accounts can change; the build no longer looks for Inno Setup in `C:\Libs`. `build.ps1 -RequireSigning`
  refuses a checkout with changes or without the tag `v<version>`, and the build manifest records the SDK and the
  bundled .NET runtime. `global.json` no longer rolls forward to a newer major SDK. Package restores are locked by
  `packages.lock.json` files, and CI, release and container builds restore in locked mode.
- Vault: versions removed by `max_versions` follow the namespace's destroy policy instead of being purged at once, so
  a token that can only write no longer makes older versions unrecoverable under a `Grace` or `Immediate` policy.
- SQLite databases are created owner-only before SQLite opens them, the write-ahead log is restricted too, and the
  material store overwrites purged records (`secure_delete`).
- KMIP: name claims are checked again once they are visible, and a timed-out registration is abandoned before it is
  passed over, so two objects can no longer end up with one name. Abandoned registrations no longer use up name
  generations. At most 4 Locate operations without a Name filter are allowed per request.
- `admin rebuild-metadata` reports every choice between competing records (warning 1370, summary 1371, `Decisions` in
  the report). The guide explains that a rebuild trusts the material store.
- A configuration reload that removes a token or client rule takes effect even when the same edit adds a namespace,
  mount or other restart-only setting (events 6030, 6031).
- TLS certificate, key and CA files, and the Azure `ClientCertificate` file, must be regular files of bounded size; on
  Linux and macOS a private key file that others can read gives a start-up warning.
- Azure: a versioned `KeyId` pins the KEK version (recommended); with a versionless `KeyId` a change of the current
  version is logged (8160), and a wrap answered by another version than the pinned one is refused (8161). Unwrap
  rebuilds the key identifier from the configured vault and key and refuses malformed versions. A disabled secret is
  recognised by Key Vault's `SecretDisabled` error code instead of the message text.
- The Windows service keeps only `SeChangeNotifyPrivilege` and `SeCreateGlobalPrivilege`. The setup helper holds its
  log file open and deletes folders without following links.
- The systemd unit adds `PrivateDevices`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`,
  `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `ProtectProc=invisible`, `RemoveIPC` and a
  `@system-service` system-call filter. `install.sh` refuses a data directory writable by group or others, or one that
  holds links or entries of other users.
- Linux packages are checked against the stage before they are signed; build and base images are pinned by digest.
  Released container images carry signed provenance attestations, and the release notes list their digests. The NuGet
  key is no longer passed on a command line.
- KMIP: a connection reset before its TLS ClientHello is an I/O error at Debug (event 3005), not an unexpected failure
  at Error, so port scans and load-balancer checks no longer flood the log. After a connection is reset or aborted
  before accept, the listener accepts the next one at once (event 3129).
- KMIP: a quarter of the TLS handshake slots is reserved for source addresses from which a client with a matching
  certificate connected in the last 24 hours, so anonymous connections from many addresses can no longer lock out known
  clients (events 3127, 3128). The first TLS record of the ClientHello must arrive in full within 5 seconds.
- Register refuses a Symmetric Key without a Cryptographic Algorithm unless it is 16, 24 or 32 bytes long. A refused
  rename no longer gives an object back a name that another object claimed in the meantime (event 1380).
- The Vault and health listeners limit connections per client address (`Vault:MaxConnectionsPerAddress`, default 64;
  IPv6 per /64) as well as in total, close excess connections before the TLS handshake, and log refusals once per
  address and 10 seconds with a count (events 4126, 4127) instead of one warning per connection.
- A Vault token may have at most `Vault:MaxConcurrentRequestsPerToken` (default 32) requests in progress; further ones
  get 429 (event 4129). All unauthenticated requests of a protocol also share one rate-limit bucket (four times the
  per-client rate).
- `GET <mount>/config` requires the `ReadMetadata` permission. Vault request bodies are parsed in place in zeroed
  buffers; secret values are no longer copied into strings that cannot be zeroed.
- The plaintext cache is swept every quarter TTL, so decrypted material stays in memory at most 1.25 ×
  `Cache:PlaintextTtl`. A read that overlaps a deletion or destroy can no longer leave the old record in the material
  cache.
- Kestrel's bad-request details stay out of every logging output, also when an output has its own level.
- Admin commands no longer open the gateway's log file. A `Logging:File:Path` that is, or rolls over onto, a SQLite
  `-wal`/`-shm`/`-journal` file, a certificate, key or CA file, or a configuration file is refused.
- Vault mounts inside another mount, and token mounts of another namespace, are configuration errors. On Linux a pepper
  or private key file owned by another user than the service account or root gives a start-up warning. The container
  image's data directory is mode 0700, and `appsettings.example.json` uses Production mode.
- AWS: the backends do not start while `AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_STS`, `AWS_ENDPOINT_URL_SSO`,
  `AWS_ENDPOINT_URL_SSO_OIDC`, or `endpoint_url` (or an `sts`/`sso` services endpoint) in the active AWS profile is set,
  because the SDK's credential providers would send their STS requests there; remove the setting or set
  `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true`.
- AWS Secrets Manager: a refused `DeleteSecret` counts as done only when `DescribeSecret` shows the secret scheduled for
  deletion; otherwise it is a refused conflict (event 8055). The IAM policy needs `secretsmanager:DescribeSecret`.
  After the configured KMS alias is moved, the health check checks the key the gateway still wraps with (event 8054).
- SqliteMaterial: after records are purged or expire, the write-ahead log is checkpointed and truncated (events 7224,
  7225). Planted or copied backup files can no longer push out real backups (event 6050).
- The material of abandoned registrations keeps a recovery window of at least 7 days, also with
  `BackendRecoveryDays: 0` or `Mode: Purge`; a deletion the store refuses is logged as refused (event 1390).
- A build that signs refuses PATH folders that other local accounts can write to or create, and relative PATH entries;
  it runs every program by a full path such accounts cannot change, runs the signing commands in their own folder with
  `NoDefaultCurrentDirectoryInExePath=1`, and checks `KEYSGATEWAY_SIGN_LINUX_CMD` like the Windows signing command.
- A build that signs deletes `bin` and `obj` under `src/` and `tests/`, refuses ignored files that MSBuild, NuGet or
  `dotnet` could read, and requires the release tag on `origin` to point at HEAD. `KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING`
  is refused with `-RequireSigning`. The Linux signing command's output is no longer printed.
- The Windows installer refuses a configuration, log, data or installation folder owned by another account, and checks
  each folder's owner and permissions again after setting them. The manual Windows steps make the Administrators the
  owner and lock each folder before anything is copied into it.
- The Linux package check requires exactly the three `.deb` members in order and allows only a known set of rpm header
  tags (which also blocks `%pretrans` and `%posttrans` programs). The NuGet packages attached to a GitHub release carry
  signed build provenance.
- KMIP: a client address becomes known for the reserved handshake slots only after a request of its session was
  processed, not with the handshake alone. An address seen again an hour or more after it was added is established, and
  new addresses no longer push established ones out of the list of 4,096 (events 3136, 3137, 3138). A connection whose
  first bytes are not a TLS ClientHello is refused at once (3003, reason `data that is not a TLS ClientHello`) instead
  of after the 10-second handshake timeout. Handshake failures are counted per reason, so the count for many clients
  (3130) names the reason of the failures it counts.
