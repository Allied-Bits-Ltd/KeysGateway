# Troubleshooting

Each entry gives the symptom, the likely causes and the fix. Messages in `code` style are quoted from the gateway, unless
the entry says they come from pg_tde or another client. Event numbers refer to the log (see
[operations.md](operations.md#logs-and-event-ids)).

Two general steps first:

- Look at the gateway log around the time of the failure. Denials, handshake failures and backend problems are logged
  with the client's address and, when known, its client rule or token name.
- Check `/health/ready`. If it answers 503, start with [Readiness answers 503](#readiness-answers-503).

If the cause still isn't clear, reproduce the problem with the `Debug` level on. It shows which client rule or token
matched, which namespace, backend and key were used, why a request was refused, and how each backend call ended and
how long it took. For a report to the developers, use `Trace`: it adds KMIP message structure, request routing and
SQL operations. Neither level writes keys, secret values, tokens, passwords or credentials, so you can share the
log. Turn the level on for the gateway only, so the ASP.NET Core output stays quiet:

```json
{ "Logging": { "LogLevel": { "Default": "Information", "Microsoft.AspNetCore": "Warning", "KeysGateway": "Debug" } } }
```

The level filters apply when the configuration file changes, without a restart. Set them back afterwards, because
both levels are verbose. See [Log levels](operations.md#log-levels).

## pg_tde and KMIP

### pg_tde cannot connect to the KMIP server

**Symptom.** Adding a KMIP provider, or creating a key, fails with a connection or TLS error. pg_tde reports
`could not connect to KMIP server: ...` with OpenSSL text such as `BIO_do_connect failed`, or an SSL or handshake error.
(These texts come from pg_tde, not from the gateway.)

**Causes and fixes.**

| Cause | How to tell | Fix |
|---|---|---|
| Wrong host or port, firewall, or the KMIP listener is not running | no KMIP log line for the client's address; `KMIP listener on {Endpoint}` (3001) missing or on another address | check `Kmip:Enabled`, `Kmip:Address`, `Kmip:Port` (default 5696) and the network path |
| The client certificate is not trusted, has expired, or lacks the client authentication purpose | `KMIP TLS handshake from <address> failed: authentication failed` (3003); logged once per address and 10 seconds, further failures are counted in 3130 | issue the client certificate from a CA listed in `Kmip:TrustedClientCaPaths`, with client authentication in its extended key usage |
| pg_tde does not trust the gateway's server certificate | handshake fails on the client side | give pg_tde the CA that issued the server certificate as its CA file |
| Too many connections | `KMIP connection from <address> refused: connection limit reached` (3007); logged once per address and 10 seconds, further refusals are counted in 3131 | raise `Kmip:MaxConnections` (default 256) or find the client that holds connections |
| The client's cipher suite is not allowed | `KMIP connection from <address> dropped: cipher suite <suite> is not allowed by the TLS policy` (3009) | use TLS 1.2 or 1.3 with a modern cipher suite |

### pg_tde reports that a key is not found at start-up

**Symptom.** PostgreSQL stops at start-up with a FATAL error like `key "<name>" not found in key provider` (pg_tde's
text). A warning before it names a connection error.

**Cause.** pg_tde 2.2.2 reports an unreachable KMIP server as "not found". The gateway was down or unreachable when
PostgreSQL started. With WAL encryption on, PostgreSQL needs the server key to start.

**Fix.** Make the gateway reachable and ready, then start PostgreSQL again. In the end-to-end test PostgreSQL started
normally, with its data intact, once the gateway was back.

If the gateway was reachable, check that the client rule maps the host to the namespace that holds the key, and that the
gateway uses the right metadata database. In Production mode, `Created a new, empty SQLite database for ...` in the
start-up log means the configured database file was not there.

### KMIP Permission Denied

**Symptom.** pg_tde or another KMIP client gets Result Reason Permission Denied. pg_tde shows the gateway's Result
Message.

| Result Message | Cause | Fix |
|---|---|---|
| `The client certificate is not authorized.` | the certificate is trusted but matches no client rule. The log shows `KMIP connection from <address> as (no matching client rule) ...` (3002) and `Denied <n> batch items from unknown client <address>` (2002) | add a client rule, or correct its criteria (the CN rule compares the CN attribute only, case-sensitively) |
| `The client is not permitted to perform this operation.` | the rule lacks a permission | add the permission to the rule's `Permissions` (default `DatabaseClient`) |
| `Destruction is not allowed in this namespace.` | Destroy while `AllowDestroy` is false | intended by default; enable it only if you need it |
| `An Active object cannot be destroyed; revoke it first.` | Destroy of an Active object | Revoke first |

After a rule is removed or changed by a reload, open connections are re-matched from their next request, so a client
can start getting Permission Denied without reconnecting.

### KMIP Authentication Not Successful or Feature Not Supported for credentials

| Symptom | Cause | Fix |
|---|---|---|
| Authentication Not Successful, `Authentication failed.`; log `KMIP header credential of <rule> from <address> refused: <reason>` (2006) | the rule requires a header credential and the request had none, several, or a wrong username or password | configure the client with the username and password from `kmip-credential create`; check that the gateway and the command used the same pepper variable |
| Feature Not Supported, `Credentials in the request header are not configured for this client; authentication uses TLS client certificates.` | the client sends a header credential but its rule has none | stop the client from sending one, or add `CredentialUsername` and `CredentialPasswordHash` to the rule |
| Feature Not Supported, `Only Username and Password credentials are supported.` | another credential type | use a username and password credential |

### KMIP General Failure

| Result Message | Cause | Fix |
|---|---|---|
| `Rate limit exceeded; retry later.` | the client rule exceeded `RateLimit` (log 2007) | raise `RateLimit:PermitsPerSecond` and `Burst`, or find the cause of the burst |
| `A backend is temporarily unavailable.` | the material store or the KEK service did not answer, or refused access (log 2004) | see [Cloud access denied](#cloud-access-denied-or-backend-unavailable) |

Other General Failure messages, for example `The object's material failed integrity verification.` or a message about
the namespace root key, mean stored data failed verification. Run `admin check --deep` and see
[RootKeyCheck mismatch](#rootkeycheck-mismatch).

### KMIP 2.0 requests are refused with Invalid Field

**Cause.** The client sends KMIP 1.x payload structures (Template-Attribute, Attribute) under protocol version 2.0, or
the reverse. The gateway refuses mixed requests instead of ignoring attributes. SecureBlackbox's `TElKMIPClient` does
this.

**Fix.** Use KMIP 1.x with that client.

## pg_tde and Vault

### Adding the Vault provider fails

**Symptom.** `pg_tde_add_database_key_provider_vault_v2` fails with an error like `Listing secrets of ... failed`
(pg_tde's text).

**Cause.** pg_tde lists the mount when the provider is added. Any status other than 200 or 404 fails. Usually the gateway
answered 403: the token is wrong (log `Vault request from <address> denied: invalid or missing token`, 4001), or the
mount is outside the token's scope.

**Fix.** See [Vault 403](#vault-403-permission-denied). Also check that pg_tde's token file holds the token on its first
line.

A warning about mount info with `(HTTP 400)` means `sys/mounts/<path>` found no mount: the mount path given to pg_tde
does not start with a configured mount path.

## Vault API responses

### Vault 403 permission denied

**Symptom.** `{"errors":["permission denied"]}`.

| Cause | How to tell | Fix |
|---|---|---|
| Missing, mistyped or unknown token | log 4001 | send the token in `X-Vault-Token` or `Authorization: Bearer` |
| The hash in the configuration was made with another pepper | log 4001 for a token that looks right | re-run `token create` with the gateway's pepper, or check `Vault:TokenPepperEnvironmentVariable` |
| The path is outside the token's mounts, or no mount matches the path | no 4001; the audit event shows the token name and status 403 | add the mount to the token's `Mounts`, or use a path under a configured mount |
| The token lacks the permission, or destroy is disabled | audit event with status 403 | add the permission (`<mount>/config` needs `ReadMetadata`); destroy also needs `AllowDestroy` on the namespace |
| The token belongs to another namespace than the mount | audit event with status 403 | use a token of the mount's namespace |

The CLIs' preflight request `sys/internal/ui/mounts/<path>` answers 403 with
`preflight capability check returned 403, please ensure client's policies grant access to path "<path>/"` for any path
the token cannot use. This is the same cause.

### Vault 404

| Symptom | Cause | Fix |
|---|---|---|
| empty `errors` on a read | the secret or version does not exist. pg_tde treats this as "key not found", which is normal before a key is created | none, or check the key name and mount |
| 404 with a full envelope and `data.data` null | the version is soft-deleted or destroyed | undelete, or read another version |
| empty `errors` on LIST | the folder is empty or does not exist (Vault behaves the same) | none |
| `unsupported path` | the path under the mount is not a KV v2 endpoint, for example a missing `data/` or `metadata/` segment | use `<mount>/data/<path>` |
| 404 with no body, on the health port | the health port serves only `/health/*` | send Vault requests to `Vault:Url`; see [Health port](#vault-requests-get-404-on-the-health-port) |
| 404 with no body, on the Vault port | the path does not start with `/v1/` and is not a health path | add `/v1/` |

### Vault 400

| Message | Cause | Fix |
|---|---|---|
| `check-and-set parameter did not match the current version` | the `cas` value is not the current version, or the mount is `WriteOnce` and the path already has a live version (also after a soft delete) | write a new path; on `WriteOnce` mounts keys never change. Use a `Versioned` mount for data that must change |
| `check-and-set parameter required for this call` | `cas_required` is set on the mount or secret | send `options.cas` |
| `No secret engine mount at <path>/` | `sys/mounts/<path>` for a path without a mount | configure the mount, or fix the client's mount path |
| `failed to parse JSON input`, `invalid value in request body`, `the request body must be a JSON object`, `no data provided` | malformed body | send `{"data":{...}}` |
| `invalid request path` | the path contains `.` or `..` segments or control characters | use plain paths |
| `invalid version number` | `?version=` is not a number | fix the query |

### Vault 409, 413, 415, 429

| Status and message | Cause | Fix |
|---|---|---|
| 409 `concurrent modification; retry the request` | too many concurrent writes to one secret | retry |
| 413 `request body too large` | body over 1 MiB | store smaller values |
| 415 `PATCH requires Content-Type application/merge-patch+json` | PATCH with another content type | set the content type |
| 429 `request path "<path>": rate limit quota exceeded` | the token, or the address of unauthenticated requests, exceeded `RateLimit` (log 4010), or the token has `Vault:MaxConcurrentRequestsPerToken` requests in progress (log 4129) | wait for `Retry-After`, or raise the limit |

A connection to the Vault port that is closed at once, before the TLS handshake, was refused by the connection limits:
the log has `Connection to the vault endpoint from <address> refused: address-limit` (4126) when one address holds
`Vault:MaxConnectionsPerAddress` (default 64) connections, or `connection-limit` when `Vault:MaxConnections` (default
1024) are open. Find the client that holds connections, or raise the limit, for example for many clients behind one NAT
address.

### Vault 500 internal error

**Symptom.** `{"errors":["internal error"]}`. The log has `Vault request failed: IntegrityFailure` (4002), or
`Vault request failed unexpectedly: <type>` (4012).

**Causes.** Stored data failed verification: the namespace root key does not match `RootKeyCheck`, the KEK refused to
unwrap (for example, the KMS key is disabled or the gateway's role may no longer decrypt), a material record is missing,
or a document was changed outside the gateway.

**Fix.** Check readiness and the readiness log (5202), then run `admin check --deep`. For a root key problem see the next
section. Event 4012 is a defect; report it with the log lines.

### Vault 503 backend temporarily unavailable

**Cause.** The material store or the KEK service is unreachable, throttling or refusing access. See
[Cloud access denied](#cloud-access-denied-or-backend-unavailable).

## Readiness answers 503

The body only says which opaque check is Unhealthy, for example `namespace-1` or `backend-2`. The log says which
component that is and why: `Readiness check <check> (<component>) failed: <detail>` (5202).

| Detail in the log | Cause | Fix |
|---|---|---|
| (no 5202 yet, status `Unknown`) | the first check run has not finished | wait one interval; check timeouts are 15 seconds |
| `the metadata store is unavailable` | the metadata database cannot be read | check the volume, path and file permissions |
| `The namespace root key could not be unwrapped.` | the KEK cannot unwrap the root key: wrong key, no permission, disabled key, or another development key | restore KEK access; with the development protector, set the same development key as before |
| `the key protector failed: <type>` | the KEK service failed in an unexpected way | check connectivity and credentials for the KEK service |
| `The namespace root key does not match the configured RootKeyCheck; ...` | see [RootKeyCheck mismatch](#rootkeycheck-mismatch) | |
| `The namespace root key document is missing although a RootKeyCheck is configured; no new root key is created.` | the gateway sees a metadata database without the namespace's root key | check that `MetadataStores:<store>:Path` points at the right file |
| `the check timed out` | the check took more than 15 seconds | check the backend's latency |
| a backend check with an access or reachability problem | see the next sections | |

## RootKeyCheck mismatch

**Symptom.** Readiness 503 with
`The namespace root key does not match the configured RootKeyCheck; the root key document may have been replaced.` in the
log. Vault requests get 500, KMIP requests General Failure. `admin check` reports `ROOT_KEY_UNUSABLE` and exits with 1.

**Causes.**

- The pinned value is wrong: a typo, or the value of another namespace.
- The metadata store was rebuilt with `admin rebuild-metadata`, which creates a new root key with a new check value.
- The configuration points at another metadata database, or a backup of another installation was restored.
- The root key document was replaced by someone with write access to the metadata store.

**Fix.**

1. Remove the pin from a copy of the configuration and run `admin check --namespace <ns>` against that copy
   (`--contentRoot <copy-dir>`). It prints the value of the root key the store now holds:
   `root key check value <check-value> (not pinned: ...)`.
2. If you rebuilt the metadata, use the value the rebuild printed, set it, and restart.
3. If the change is unexplained, treat it as a security incident. Do not just copy the new value into the
   configuration; first find out how the document changed. See [security.md](security.md).

A malformed value stops start-up with
`Namespaces:<ns>:RootKeyCheck must be the 32-character lowercase hexadecimal value the gateway logs or 'admin check' prints.`

## Start-up configuration errors

The gateway exits with code 1 and prints `Invalid KeysGateway configuration:` followed by every problem it finds without
opening a database or a store. The `admin` commands print the same list and exit with 2. Fix those problems and start
again: problems that need a database or store (for example `cannot open the SQLite database`) come after them.
`KeysGateway.Server config validate` prints the same list without starting the server; it does not print warnings.

| Message | Fix |
|---|---|
| `Vault: the token pepper environment variable 'KEYSGATEWAY_TOKEN_PEPPER' is not set.` | set the variable (create it with `pepper create`); `admin` commands need it too |
| `Vault: the token pepper must be at least 32 bytes.` / `Vault: the token pepper is not valid base64.` | use the output of `pepper create` |
| `Vault:Tokens:<name>: TokenHash must be 64 hexadecimal characters (see 'token create').` | copy the `TokenHash` line, not the token |
| `Vault:Url: plain HTTP is refused in Production mode; use https.` | configure HTTPS with a certificate |
| `Vault: CertificatePath and CertificateKeyPath are required.` / `Kmip: CertificatePath and CertificateKeyPath are required.` | set both PEM paths |
| `Kmip: cannot load the certificate: <reason>` / `Vault: cannot load the certificate: <reason>` | check the paths, file permissions and that the key matches the certificate |
| `Kmip:TrustedClientCaPaths: at least one client CA is required (client certificates are mandatory).` | add the CA that issues client certificates |
| `Kmip:ClientRules: Client rule '<name>' has no matching criteria. (Parameter 'options')` / `... has an empty matching criterion. ...` | give each rule at least one non-blank criterion |
| `Kmip:ClientRules: Client rule '<name>' needs both CredentialUsername and CredentialPasswordHash, or neither. (Parameter 'options')` | set both or neither |
| `Kmip: client-rule credentials need a base64 pepper of at least 32 bytes in '<variable>'.` | set the credential pepper variable |
| `Kmip: RevocationMode must be NoCheck, Online or Offline (got '<value>').` | fix the value |
| `Kmip:ClientRules:<name>: unknown namespace '<ns>'.`, `Vault:Mounts:<path>: unknown namespace '<ns>'.`, `Vault:Tokens:<name>: unknown namespace '<ns>'.` | define the namespace, or fix the name |
| `Namespaces:<id>: invalid namespace identifier (lowercase letters, digits and single hyphens, 1-63 characters).` | rename the namespace |
| `Namespaces:<id>: unknown or invalid backend '<name>'.` / `... unknown or invalid metadata store '<name>'.` | fix the reference; an earlier error about that backend or store may be the real cause |
| `MetadataStores:<name>: the InMemory store is for development only.` / `Backends:<name>: the InMemory material store is for development only.` | use SQLite or a cloud store in Production |
| `Backends:<name>: the Development protector is not production grade and is refused in Production mode.` | use `AwsKms` or `AzureKeyVaultKey` |
| `Backends:<name>:Store: SqliteMaterial keeps the only copy of the key material; set AcknowledgeSingleCopy to true to confirm.` | set `AcknowledgeSingleCopy` after reading [deployment.md](deployment.md) |
| `Backends:<name>:Store: BackupDirectory is required for SqliteMaterial in Production mode.` / `... must not be the database's own directory.` | set a separate backup directory |
| `Backends:<name>: BackupDirectory is used by another SqliteMaterial backend; give each backend its own.` | give each backend its own directory |
| `MetadataStores:<name>: cannot open the SQLite database: <reason>`, `Backends:<name>:Store: cannot open the SQLite database: <reason>` | check the path and permissions; network file systems are refused. `SQLite error 26 (file is not a database)` or `11 (database disk image is malformed)`: the file is not a SQLite database or is damaged; restore it from a backup (exit code 1). `SQLite error 5` or `6` (busy, locked): another process holds the database, for example a second gateway on the same volume; the exit code is 75 and systemd restarts the gateway |
| `Vault:Mounts:<path>: the mount lies inside the mount '<other>' ...` | mount paths must not contain one another; remove or rename one of the two |
| `Vault:Tokens:<name>: Mounts names '<mount>', a mount of the namespace '<ns>' ...` | a token can use only mounts of its own namespace; fix the token's `Namespace` or `Mounts` |
| `Logging:File:Path: the log file '<path>' would write over, or roll over onto, the file or folder of <other>.` | choose a log path apart from databases (and their `-wal`, `-shm` files), backups, peppers, certificates, keys and configuration files |
| `<Setting>: the directory '<dir>' does not exist. Create it before the gateway starts; the gateway does not create it.` | create the directory (the data directory, a backup directory) and give the service account write access |
| `Backends:<name>: the Azure credential kind '<kind>' is for development only; use ManagedIdentity, WorkloadIdentity or ClientCertificate.` | use a production credential kind |
| `Backends:<name>:Protector: AllowedKeyArns must contain full KMS key ARNs (arn:...:key/...), not aliases or key ids.` | use full key ARNs |
| `Health: Url must use a different port from the Vault API.` | choose another port |
| `Health: Url must be an http:// URL with an IP address, localhost, 0.0.0.0 or [::] (the probe endpoint carries no secrets).` | fix the URL |
| `Vault: Url must use an IP address, localhost, 0.0.0.0 or [::] as its host.` | listen on an address, not a host name |
| `Health: Interval must be from 5 seconds to 1 hour.` | fix the interval |
| `RateLimit: PermitsPerSecond must be 0 (off) or more, and Burst at least PermitsPerSecond.` | fix the values |
| `Cache: PlaintextTtl must be from 0 (off) to 5 minutes.` | fix the value |
| `Unsafe backend (refused in Production mode): <component>: <problems>` | fix the KEK or vault, for example enable the key or turn on purge protection; see [security.md](security.md) |

`Backend currently unreachable: <component>: <problems>` is a warning, not an error: the gateway starts, and readiness
reports the backend as Unhealthy until it is reachable.

## Installers and packages

The installers write a log of every step, without secret values. Read it first: `C:\ProgramData\KeysGateway\logs\setup.log`
on Windows, `/var/log/keysgateway-install.log` on Linux. See [Installation](installation.md).

### Windows installer

| Symptom | Cause | Fix |
|---|---|---|
| exit code 7, or a message that a folder "existed before the installation and was not created by an administrator" or is a link | a first installation refuses a folder that already exists and holds links or items owned by other users | check the folder, delete what is not yours, run setup again |
| `The folder ... is not safe: other users may rename or change its parent folder` | a custom folder whose parent can be changed by other users (for example a folder an administrator created directly below `C:\`) | use the default location, or allow only administrators to change the parent |
| "The data directory is not empty and holds no KeysGateway database" | the chosen data folder holds other files | choose an empty or new folder |
| exit code 10: installed, but the service was not started | no configuration (a silent installation without `/CONFIG`), an invalid configuration, or the service stopped at once | read `setup.log`; run `KeysGateway.Server config validate --contentRoot C:\ProgramData\KeysGateway\config` from an elevated console; fix it; start the service |
| exit code 11: the files were installed, but configuring failed | the service, a permission, the Event Log source or the firewall rule could not be set | read `setup.log`, fix the cause, run setup again (a repair) |
| the service is stopped after an upgrade | it was stopped before the upgrade; an upgrade starts it only if it was running | start it |
| a change to the service account, failure actions or folder permissions is gone after an upgrade | an upgrade or repair resets them to the installer's values | set them again, or accept the defaults |
| the service does not start and `setup.log` has no reason | the cause is in the service's own output | run the service's command line in an elevated console, or read the Application event log (source `KeysGateway`) |
| after a repair, evaluation data does not open | the service was deleted by hand and recreated, so a new development key was generated | use the Development backend for throw-away data only |

### Linux packages and install.sh

| Symptom | Cause | Fix |
|---|---|---|
| exit code 1 with "systemd" or "machine type" in the message | `install.sh` needs a running systemd of version 248 or later (for `LoadCredential=`) and a bundle that matches the machine (`x64` or `arm64`) | use a supported distribution and the matching bundle, or the XCOPY package |
| the unit fails to start after `apt install` or `dnf install` of the package alone | the packages do not check the systemd version; before 248 `LoadCredential=` with `%d` does not work | use a distribution with systemd 248 or later (`systemctl --version`) |
| exit code 1, unsupported package manager | apt or dnf/yum is required (zypper is not supported) | use the XCOPY package |
| exit code 1, checksum | the package does not match `SHA256SUMS` | download again, and [verify the download](security.md#verifying-a-download) |
| exit code 1, a package is missing (with `--no-deps`) | the message names the missing package, for example OpenSSL 3 | install it, or run without `--no-deps` |
| exit code 1, unusable data directory | the path is relative, a link, under `/home`, `/root`, `/tmp` or a system directory, not empty, owned by someone else, or has a parent another user can write to | choose another directory |
| exit code 1, downgrade refused | the installed version is newer | downgrades are not supported; install the newer version, or remove the package first |
| exit code 2 | a usage error, or questions without a terminal | give the flags, or `--silent`, or run it from a terminal |
| exit code 10: installed, but the service was not started | `--silent` without `--config`, an invalid configuration, or the service stopped again | read the journal (`journalctl -u keysgateway`, `journalctl -t keysgateway-install`) and the install log; fix `/etc/keysgateway/appsettings.json`; `systemctl start keysgateway` |
| the unit fails at once with no restart loop | `/etc/keysgateway/appsettings.json` or `/etc/keysgateway/secrets/token-pepper` is missing, or the credential could not be loaded (exit 243) | create the file; `keysgateway pepper create --out /etc/keysgateway/secrets/token-pepper` as root |
| the service starts but cannot read a certificate | the file is under `/home`, `/root`, `/tmp` or `/var/tmp`, which the service cannot see, or not readable by the user `keysgateway` | copy it into `/etc/keysgateway/certs` (`root:keysgateway`, 0640 for the key) |
| the service cannot write to a custom data directory | the drop-in `data-dir.conf` is missing, or the directory is not owned by `keysgateway` | keep the drop-in; `chown keysgateway` the directory, mode 0700; `systemctl daemon-reload` |
| `keysgateway admin ...` as root is refused | the command needs systemd to run as the service user | run it as the `keysgateway` user (`sudo -u keysgateway`) |
| `keysgateway admin ...` cannot reach the cloud, but the service can | the service's cloud credentials are only in `Environment=` of a drop-in, which the command does not get | use the machine's identity, or the AWS shared files in `/var/lib/keysgateway/.aws/`; see [Installation](installation.md#the-keysgateway-command) |
| a stopped service is still stopped after an upgrade | by design: it is restarted only if it was running | `systemctl start keysgateway` |

### XCOPY package

| Symptom | Cause | Fix |
|---|---|---|
| a message that a directory does not exist | the server does not create the data folder | create `data/` (the package has an empty one) or the folder named in the configuration |
| `Permission denied` for `run.sh` or `KeysGateway.Server` on Linux | the package was extracted without permissions (for example from a `.zip`) | extract the `.tar.gz` as root, or `chmod +x run.sh KeysGateway.Server` |
| relative paths point to the wrong folder | they resolve against the content root (`config/` with the launchers), not the current directory | use paths relative to `config/`, or absolute paths |

## Cloud access denied or backend unavailable

The AWS and Azure backends have been tested against SDK fakes only, not against live services. The behaviour below is
what the code does.

| Where | What happens |
|---|---|
| Material store (Secrets Manager, Key Vault secrets) refuses access | treated as unavailable: Vault 503 `backend temporarily unavailable`, KMIP General Failure `A backend is temporarily unavailable.` |
| KEK service unreachable, throttling, or failing with a server error | treated as unavailable, as above |
| KEK refuses to unwrap (access denied, disabled or deleted key, wrong key) | treated as an integrity failure: Vault 500 `internal error`, KMIP General Failure, readiness Unhealthy |
| Start-up health check cannot reach a backend | warning `Backend currently unreachable: <component>: <problems>`; start-up continues |

Messages in the log and in readiness details include:

- `AWS Secrets Manager denied the <operation> request (access denied or invalid credentials). Check the gateway's IAM permissions and credentials.`
- `AWS KMS denied the <operation> request (access denied or invalid credentials). Check the gateway's IAM permissions and credentials.`
- `AWS KMS refused to unwrap the data key (<code>).`
- `Azure Key Vault denied access for '<operation>' (status <status>). Check the gateway identity's permissions.`
- `Authentication to Azure failed for '<operation>'.`

**Fix.** Check the identity the gateway runs as (AWS default credential chain; the Azure credential kind in the
configuration) and its permissions on the store and the key. On AWS, marking records destroyed also needs
`secretsmanager:UpdateSecretVersionStage`. The plaintext cache (`Cache:PlaintextTtl`, off by default) can bridge short
KEK outages for keys read recently.

## Vault requests get 404 on the health port

**Symptom.** Requests to `/v1/...` on the `Health:Url` port answer 404, even with a valid token.

**Cause.** By design. The health port is plain HTTP and serves only `/health/*`, so tokens and secrets never cross the
network unencrypted.

**Fix.** Send Vault requests to `Vault:Url` over HTTPS. The health endpoints are also served there.

## curl on Windows fails the revocation check

**Symptom.** On Windows, `curl` against the gateway's HTTPS endpoint fails with a schannel error about the certificate
revocation check, although `--cacert` points at the right CA.

**Cause.** curl on Windows uses schannel, which tries to check revocation. Test certificates from a private CA usually
have no revocation information. The gateway is not involved.

**Fix.** For tests with such certificates, add `--ssl-no-revoke` on the client side, as the project's test scripts do:

```sh
curl --ssl-no-revoke --cacert <path-to-ca.pem> https://<gateway-host>:8200/v1/sys/health
```

In production, use certificates whose revocation can be checked, or a client that does not need it. This is a client
setting only; it changes nothing on the gateway.

## admin commands fail

| Symptom | Cause | Fix |
|---|---|---|
| exit 2 with `Invalid KeysGateway configuration:` | the command validates the configuration like the gateway, including the token pepper and certificates | run it with the gateway's environment and content root (`--contentRoot`) |
| `ROOT_KEY_UNUSABLE` with the development protector | no development key variable set, so a random key is used | set the same development key as the gateway |
| `Refusing to write a report over a configured database: <path>` / `The report file already exists: <path>` | reports are always new files | choose a new file name |
| `The target is a configured metadata store; rebuild into a new file.` | the rebuild target is a live database | use a new target file |
