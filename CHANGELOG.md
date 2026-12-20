# Changelog

All notable changes to KeysGateway are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html): the public API of the NuGet packages, the configuration
format, the command line, and the KMIP and Vault behaviour clients rely on are the compatibility surface.

A release is made from a version heading below (`## [x.y.z] - yyyy-mm-dd`); the release workflow refuses a tag that
has no matching heading and uses that section as the release notes.

## [Unreleased]

### Added

- The KeysGateway icon: on `KeysGateway.Server.exe`, on the Windows installer and uninstaller (with the wizard pictures),
  in the `.deb` and `.rpm` packages (hicolor icon theme), in the NuGet packages (`PackageIcon`), and in the README and the
  user guide. The files are in `assets/`; `tools/make-icon-assets.ps1` makes the derived ones.

### Fixed

- Linux packages: the service started but systemd stopped it after `TimeoutStartSec`, because the gateway did not
  recognise systemd under `ProtectProc=invisible` and never reported that it was ready. It now also recognises
  systemd by the notification socket.
- Linux installer: the online user guide link held the versions of the runtime packs from the build manifest.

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

What 1.0.0 does differently from the pre-release builds, described as it behaves now.

- Relative paths in the configuration resolve against the content root (`--contentRoot`), not the current directory. A
  relative `--contentRoot` is resolved against the application directory, as the .NET host does, also when the
  language setting is read.
- The readiness checks run every `Health:Interval` whether or not a health endpoint is served (a KMIP-only gateway
  without `Health:Url`, or `Health:Enabled` set to `false`). A gateway therefore stops wrapping keys locally with an
  Azure RSA KEK that has been disabled or deleted, and picks up a rotated Azure KEK, without a restart.
- Owner-only directories that the gateway creates (for the pepper file, databases and backups) are created with every
  missing parent at mode 0700 on Linux and macOS.
- The SQLite material store waits for a locked database as long as the configured busy timeout.
- The Windows Event Log source is `KeysGateway`, in a console and as a service. Register it once as an administrator;
  the installer does.
- The syslog output sends its queued messages when the server stops.
- `TtlvItem` accessors throw `TtlvWrongTypeException`, a public type derived from `InvalidOperationException` that
  carries the tag and the actual and expected types. `TtlvFormatException` has a `Tag` property.
- `Vault:MaxConnections` (default 1024) bounds the connections of the Vault API, and of the health endpoint when it is
  served on the same listener; request headers must arrive within 10 seconds, and idle keep-alive connections close
  after 30 seconds. A separate `Health:Url` listener has its own limits (256 connections, 16 per address).
- Exit codes: 1 for an invalid configuration, including values that do not convert to their setting's type (a reload
  refuses such an edit, event 6002); 70 when a background service fails, also during start-up, or is ended by an
  unexpected cancellation (events 6062, 6063); 75 when a SQLite store is busy or locked, on an I/O error, an unexpected
  start-up exception or a listener that cannot start (events 6033, 6060), or 1 when its port may not be bound at all;
  0 for a stop signal, also during start-up. systemd and the Windows service recovery actions restart the gateway after
  70 and 75. A SQLite store that cannot be opened is reported with the SQLite error code and description.
- Permissions, write policies and revocation modes are given by name. Empty or duplicate token, rule and mount names,
  duplicate token hashes, token mounts that are not configured or belong to another namespace, and Vault mounts inside
  another mount are configuration errors. `Health:Url` must not use port 0.
- KMIP: at most 64 Object Groups per object; AES keys are 16, 24 or 32 bytes; a Symmetric Key cannot carry an
  asymmetric algorithm, and Register refuses a Symmetric Key without a Cryptographic Algorithm unless it is 16, 24 or 32
  bytes long; client attribute names that start with `x-kg-` in any case, or with `y-`, are refused. An object stored
  with more than 64 Object Groups or with such attributes still loads and can drop them, but cannot add more.
- Vault: a non-zero `delete_version_after`, an empty version list for `delete` or `undelete`, and a PATCH without
  `options.cas` where check-and-set is required get 400. A request whose client goes away before the gateway has done it
  is audited as `cancelled`; one whose answer is already being sent (a decrypt whose plaintext was sent) keeps its own
  outcome.
- Pepper files larger than 64 KiB are refused, and on Linux and macOS a pepper file readable by its group or others
  gives a start-up warning.
- Development mode is reported as a start-up warning. Backup retention ignores backup names dated in the future.
  Unexpected exceptions in health and readiness checks are reported as failed checks (event 5203), and the check loop
  keeps running.
- The Windows firewall rule applies to Domain and Private networks. The installer's `/FIREWALLPUBLIC` switch (helper
  `-FirewallPublic`) adds Public networks, and an upgrade narrows an existing rule unless it is given. When every
  connected network is a Public network, the installer says that the rule does not apply and points to
  `/FIREWALLPUBLIC`.
- Admin commands log to syslog and the Event Log, never to the gateway's own log file, which they do not open; their
  start and outcome are Information events 5380 and 5381.
- Vault audit records and metrics name the operation by the mount that routes the request; a path under no configured
  mount is `kv-unknown`. The audit trail reports the refusals it left out at the end of each 10-second window, with the
  next request of any client.
- Event 1007 says that the material could not be deleted (a deletion with the recovery window, not a purge). Event
  1008 (a refused deletion) is a warning once per object and process; repeats are Debug event 1372.
- `build-manifest.json` lists the runtime and apphost packs of the build, the SDK of the repository root and the
  bundled .NET runtime. CI and the release build install the .NET SDK named in `global.json`, which does not roll
  forward to a newer major SDK.

### Security

The protections below were added or tightened during the security review before this release.

#### Key material, metadata and stores

- The reconciler acts only on the verified metadata document: someone with write access to the metadata store who
  changes index rows to `Provisional` cannot make it abandon and purge a committed key (event 1005). A document that
  fails verification does not stop the reconciler (event 1006).
- The material of abandoned registrations is deleted with the backend's recovery window, at least 7 days, also with
  `BackendRecoveryDays: 0` or `Mode: Purge`; a deletion the store refuses is logged as refused (event 1390). Abandoned
  registrations do not use up name generations.
- Destroy records material as gone only when the backend accepted the deletion: Azure purge protection reports the
  recovery date (event 8120), and refused AWS deletions are retried (event 1008). One failing object does not stop the
  retirement of the others.
- KV and Transit: when writing a secret's version list or a key document fails, the new version's material record is
  purged only once the write can no longer take effect (a fence on the document); otherwise the reconciler settles it
  (warnings 1606, 1608). A failed Transit create or first KV write whose document is still missing is completed by the
  gateway (outcome `committed`). An unused record that cannot be purged is tagged as destroyed (events 1609–1615).
- `admin check` reports such tagged records as `MATERIAL_LEFTOVER`, and the reconciler requests their deletion by the
  destroy policy once after the start and then daily (step `sweep-leftovers`, events 1616–1619). The sweep runs after
  the other reconciler steps and on its own, so a failing sweep (for example a material store whose listing fails)
  never holds up the retirement of destroyed objects, KV versions or Transit key versions (event 5006); a sweep that
  failed or was skipped because of check errors is tried again after an hour (event 5016). Records the reconciler has
  not settled when an unexpected error stops it wait for its next run.
- Vault: versions removed by `max_versions` follow the namespace's destroy policy, so a token that can only write cannot
  make older versions unrecoverable under a `Grace` or `Immediate` policy.
- `admin rebuild-metadata` keeps the newest of several records of one KV or Transit version (the one a retry
  committed), reports every choice between competing records (warning 1370, summary 1371, `Decisions` in the report),
  names the Transit keys whose `min_decryption_version` was reset (warning 1605, a `Warnings` list in the report, exit
  code 3), skips records tagged as destroyed, and refuses records whose KV version, Transit version or Transit
  generation is outside what the gateway writes (Transit rotation stops at version 1000, KV writes at version
  1,073,741,824). The guide explains that a rebuild trusts the material store, and that putting back a purged record or
  removing a destroyed tag needs write access to the material store but no KEK.
- SQLite databases are created owner-only before SQLite opens them, the write-ahead log is restricted too, and the
  material store overwrites purged records (`secure_delete`). After records are purged or expire, the write-ahead log is
  checkpointed and truncated (events 7224, 7225).
- Scheduled SqliteMaterial backups are recorded in the material database. Retention counts, keeps and deletes only
  recorded backups, keeping those recorded last, also when `BackupDirectory` ends with a path separator, so copies of
  purged and destroyed keys do not stay in old backups; planted or copied backup files cannot push out real ones (event
  6050).
- Two KMIP objects cannot end up with one name: name claims are checked again once they are visible, a timed-out
  registration is abandoned before it is passed over, and a refused rename does not give an object back a name that
  another object claimed in the meantime (event 1380).

#### Caches and memory

- The encrypted-record cache and the plaintext cache are each bounded at 64 MiB and do not cache records over 64 KiB.
  The plaintext cache is swept every quarter of `Cache:PlaintextTtl`, so decrypted material stays in memory at most
  1.25 × the TTL, and the sweep zeroes the entries it removes. A read that overlaps a deletion or destroy cannot put the
  old record back into either cache.
- The Transit key cache zeroes expired entries every quarter of `Cache:TransitKeyTtl` (at most 1.25 × the TTL in memory;
  event 1607) without scanning all entries at capacity, and finds a key in a few reads however often its name was
  deleted and created again. Both caches measure entry age on a monotonic clock.
- Vault and Transit request bodies are read into buffers that grow with the bytes received (not sized by
  `Content-Length`) and parsed in place in zeroed buffers. Secret values, and Base64 plaintext and context, are decoded
  without copies into strings that cannot be zeroed, and decrypted Transit plaintext is written straight into pinned
  memory.

#### KMIP listener

- Silent connections are closed after 5 seconds without a ClientHello; the whole ClientHello, however many TLS records
  it is split into, must arrive within those 5 seconds. A ClientHello larger than 16 KiB, spread over more than 32 KiB of
  records, or a connection whose first bytes are not a TLS ClientHello is refused at once (event 3003, reason
  `data that is not a TLS ClientHello`).
- The handshake pool holds 256 connections; IPv6 sources count per /64; certificates that match no client rule take no
  connection slots. A quarter of the handshake slots is reserved for addresses from which a client with a matching
  certificate made a request in the last 24 hours (events 3127, 3128). An address seen again an hour or more after it
  was added is established, and new addresses do not push established ones out of the list of 4,096 (events 3136–3138).
  A reload that changes the client rules, trusted client CAs or revocation mode forgets the known addresses (event
  3132).
- Failed handshakes (3003), connections refused at a limit (3007), connections that time out (3004) and connections
  without a client certificate in library use (3002, 3006) are logged once per client address and 10 seconds, with the
  rest counted (events 3130, 3131, 3133, 3134, 3135; handshake failures are counted per reason). A connection reset
  before its ClientHello is a Debug I/O event (3005), so port scans and load-balancer checks do not flood the log, and
  the listener accepts the next connection at once (event 3129); an accept error does not stop the listener (event
  3013).
- At most 4 Locate operations without a Name filter are allowed per request.

#### Vault API and Transit

- `X-Vault-Wrap-TTL` and `X-Vault-Wrap-Format` (response wrapping) are refused with 400 on KV and Transit paths; the
  gateway never returns a plain secret where a wrapping token was asked for.
- A token reaches a Transit mount only when its `Mounts` list names it; an empty list covers the namespace's KV mounts
  only, so a token made for KV cannot create or rotate Transit keys. Name the Transit mounts in the tokens that use them.
- A token without the permission an endpoint needs is refused (403) before its request body is read; encrypt, decrypt
  and rewrap also check the 1,000-item batch limit before any item is read (events 4204, 4205, 4207).
  `GET <mount>/config` requires the `ReadMetadata` permission.
- A token may have at most `Vault:MaxConcurrentRequestsPerToken` (default 32) requests in progress, Transit included;
  further ones get 429 (event 4129). All unauthenticated requests of a protocol share one rate-limit bucket (four times
  the per-client rate), and invalid Vault paths are rate limited.
- The Vault and health listeners limit connections per client address (`Vault:MaxConnectionsPerAddress`, default 64;
  IPv6 per /64) as well as in total, close excess connections before the TLS handshake, and log refusals once per
  address and 10 seconds with a count (events 4126, 4127). Beyond 100 client addresses in 10 seconds, on KMIP and the
  Vault API, further addresses share one warning or audit event, shown as `(many clients)`; a client hidden in such a
  record is named when it is refused again in a later interval.
- Transit: `associated_data` and `padding_scheme` are refused in a `batch_input` item as in the body, and `datakey`
  refuses a non-empty `associated_data`, so no ciphertext is returned that is not bound to data the client gave.
- Transit: the audit outcome of an encrypt or decrypt batch comes from its items, not from the status that
  `partial_failure_response_code` chose, and the detail names the status and the item counts.
  `partial_failure_response_code` values below 200, and 204, 205 and 304, are ignored like other invalid values (the
  status stays 400).
- Transit: creating a key whose name Vault would not accept answers 404 `unsupported path`, and encrypt does not
  auto-create one (event 4206).
- Kestrel's own endpoint settings (`Kestrel:Endpoints`, `Kestrel:EndpointDefaults`, `Kestrel:Certificates`),
  `preferHostingUrls` and `ASPNETCORE_FORWARDEDHEADERS_ENABLED` are refused at start-up, and Kestrel does not read its
  configuration section, so no listener outside `Vault:Url` and `Health:Url` can serve the Vault API. Kestrel's
  bad-request details stay out of every logging output, also when an output has its own level.

#### Cloud backends

- AWS SDK exceptions are not attached to the gateway's exceptions, and KMIP event 2004 carries the gateway's own reason
  instead of the exception object, so no SDK message or response text reaches the log outputs.
- AWS: the KMS and Secrets Manager clients ignore `AWS_ENDPOINT_URL*` and `endpoint_url`, and the backends do not start
  while `AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_STS`, `AWS_ENDPOINT_URL_SSO`, `AWS_ENDPOINT_URL_SSO_OIDC`, or `endpoint_url`
  (or an `sts`/`sso` services endpoint) in the active AWS profile is set, because the SDK's credential providers would
  send their STS requests there. Remove the setting or set `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true`.
- AWS KMS: the key is resolved to its ARN once and every wrap uses that ARN; a wrap answered with another key is
  discarded (event 8036). Readiness reports Unsafe when the alias is moved (event 8037) and keeps checking the key the
  gateway still wraps with (event 8054). Access denied on the start-up check is Unsafe, as on Azure.
- AWS Secrets Manager: a refused `DeleteSecret` counts as done only when `DescribeSecret` shows the secret scheduled for
  deletion; otherwise it is a refused conflict (event 8055). The IAM policy needs `secretsmanager:DescribeSecret`.
- Azure: a versioned `KeyId` pins the KEK version (recommended); with a versionless `KeyId` a change of the current
  version is logged (8160), and a wrap answered by another version than the pinned one is refused (8161). Unwrap
  rebuilds the key identifier from the configured vault and key and refuses malformed versions. A disabled secret is
  recognised by Key Vault's `SecretDisabled` error code.

#### Audit, logging and configuration

- Audit lines start with `outcome` and `detail`; values with spaces, `=`, quotes or control characters are quoted and
  escaped, long values are cut, and KMIP records only well-formed object identifiers, so clients cannot forge or
  inflate audit fields. Refusals without a token and rate-limited requests are recorded once per client and 10 seconds
  with a count.
- A `Logging:File:Path` that is, or rolls over onto, a SQLite `-wal`, `-shm` or `-journal` file, a certificate, key or
  CA file, or a configuration file is refused.
- TLS certificate, key and CA files, and the Azure `ClientCertificate` file, must be regular files of bounded size. On
  Linux and macOS a private key file that others can read, or a pepper or private key file owned by another user than
  the service account or root, gives a start-up warning.
- A configuration reload that removes a token or client rule takes effect even when the same edit adds a namespace,
  mount or other restart-only setting (events 6030, 6031).
- The effective-configuration log shows an empty token `Mounts` list as all KV mounts. The container image's data
  directory is mode 0700, and `appsettings.example.json` uses Production mode.

#### Installation and services

- Windows service: it keeps only `SeChangeNotifyPrivilege` and `SeCreateGlobalPrivilege`.
- Windows installer: it refuses a configuration, log, data or installation folder owned by another account, and checks
  each folder's owner and permissions again after setting them. The installer and setup helper refuse planted temporary
  files and folders created by another account during setup, and the helper holds its log file open and deletes
  folders without following links.
- Windows uninstaller: it runs the installed helper, not a copy in the temporary folder, and ends any process still
  running as the service account, through a handle opened before the account is checked again (so a reused process
  ID never ends another process), before it deletes the configuration and logs. Purging never follows a folder
  replaced by a link, and a configuration or log folder that purging keeps (a process could not be ended, or a link) is
  shown in a message.
- Manual Windows installation: the user guide and the XCOPY README make the Administrators the owner and set protected
  permissions on the configuration, data and package folders, creating each folder already locked, with absolute paths,
  before anything is copied into it, and stopping at the first error. With inherited permissions every local user could
  read the private keys and add a configuration file.
- Linux: the systemd unit adds `PrivateDevices`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`,
  `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `ProtectProc=invisible`, `RemoveIPC`, `LimitCORE=0` and
  a `@system-service` system-call filter. `install.sh` refuses a data directory writable by group or others, or one that
  holds links or entries of other users.

#### Build, signing and release

- Packages are checked before they are signed: Linux packages against the stage; a `.deb` must have exactly its three
  members in order, with every entry of the data and control archives (the maintainer scripts) owned by `root`/`root`
  by number and by name; rpm headers may carry only a known set of tags, each once (which also blocks `%pretrans` and
  `%posttrans` programs). `KEYSGATEWAY_BSDTAR` names the bsdtar that checks them, so that MSYS2's `usr\bin` need not be
  on `PATH`. Linux packaging on Windows names a `tar.exe` without xz support and says where to get one.
- A signing build (`build.ps1 -RequireSigning`) refuses a checkout with changes, files marked skip-worktree or
  assume-unchanged, ignored files that MSBuild, NuGet or `dotnet` could read, a release tag `v<version>` that is missing
  or does not point at HEAD on `origin`, `-VersionOverride`, and `KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING`. It deletes `bin`
  and `obj` under `src/` and `tests/` first.
- A signing build checks, before the build and again before each signing step, that no other local account can change
  what it runs or reads:
  - every file and folder in the checkout and the artifacts folder must belong to SYSTEM, Administrators,
    TrustedInstaller or the build account and give no other account write access;
  - nobody else may create files in the folders above them (MSBuild, NuGet and `dotnet` read files from there), and a
    `.globalconfig` above the checkout is refused;
  - the signing commands (`KEYSGATEWAY_SIGN_PE_CMD`, `KEYSGATEWAY_SIGN_LINUX_CMD`), the Inno Setup compiler, `dotnet`
    with every folder below it, programs from Git for Windows or MSYS2 (git, ssh, bsdtar, checked with their whole
    installation), PATH folders, Docker CLI plug-in folders and the Docker configuration are checked the same way,
    following links; relative PATH entries are refused.

  Programs run by a full path, and signing commands run in their own folder with `NoDefaultCurrentDirectoryInExePath=1`;
  their output is not printed. Empty root `Directory.Build.targets` and `Directory.Build.rsp` end MSBuild's upward
  search, the publish passes `-noAutoResponse`, the build does not look for Inno Setup in `C:\Libs`, `nuget.config`
  limits package sources to nuget.org and clears fallback package folders, and signing builds pin `NUGET_PACKAGES`.
- Package restores are locked by `packages.lock.json` files, and CI, release and container builds restore in locked
  mode. Build and base images are pinned by digest.
- Released container images carry signed provenance attestations, and the release notes list their digests; the NuGet
  packages attached to a GitHub release carry signed build provenance. NuGet packages are published to nuget.org
  through Trusted Publishing, so no NuGet API key is stored or passed on a command line.
