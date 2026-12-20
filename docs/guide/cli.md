# Command-line reference

Everything is one executable, `KeysGateway.Server` (`KeysGateway.Server.exe` on Windows). In the container image the
entry point is `dotnet /app/KeysGateway.Server.dll`, so the same arguments follow the image name.

| Command | Purpose |
|---|---|
| `KeysGateway.Server` | run the gateway |
| `KeysGateway.Server pepper create [--out <file>]` | create a random token pepper, printed or written to a new file (owner-only on Linux and Unix; on Windows it inherits the ACL of its folder) |
| `KeysGateway.Server cert create --out-dir <dir> ...` | make a certificate authority, a server certificate and a client certificate for a trial installation |
| `KeysGateway.Server token create` | create a Vault token and its hash |
| `KeysGateway.Server kmip-credential create <username>` | create a password and hash for a KMIP header credential |
| `KeysGateway.Server config init --out <file> ...` | write a starter configuration from non-secret inputs |
| `KeysGateway.Server config validate` | check the configuration offline, as the server does at start-up |
| `KeysGateway.Server license check` | check the license key file and show what it grants |
| `KeysGateway.Server admin <command>` | offline administration: `backup`, `check`, `rebuild-metadata`, `help` |

All examples use placeholders. Never paste real tokens, peppers or keys into shell history or tickets.

## Configuration and environment

The gateway and the `admin` commands read the same configuration: the `KeysGateway` section of `appsettings.json` in the
content root, plus the other standard .NET configuration sources (`appsettings.<environment>.json`, environment
variables such as `KeysGateway__Mode`, and command-line overrides).

| Option or variable | Meaning |
|---|---|
| `--contentRoot <dir>` | the directory that holds `appsettings.json` |
| `--environment <name>` | the .NET environment name, which selects `appsettings.<name>.json` |
| `--KeysGateway:<key> <value>` | override one setting, for example `--KeysGateway:Mode Development` |
| `ASPNETCORE_CONTENTROOT`, `DOTNET_CONTENTROOT` | the content root; the container image sets both to `/etc/keysgateway` |
| `KEYSGATEWAY_TOKEN_PEPPER` | the base64 token pepper (at least 32 bytes). The name is configurable with `Vault:TokenPepperEnvironmentVariable`; KMIP credential hashes use `Kmip:CredentialPepperEnvironmentVariable`, which defaults to the same variable |
| the variable named in `DevelopmentKeyEnvironmentVariable` | the base64 256-bit key of the development protector; without the setting, a random key is used per process and nothing survives a restart; a named variable that is unset or malformed stops the start |

Cloud credentials are never in the configuration. AWS uses the SDK's default credential chain; Azure uses the kind set
in `Backends:<name>:AzureCredential`. See [configuration.md](configuration.md).

## Run the gateway

```text
KeysGateway.Server [--contentRoot <dir>] [--environment <name>] [--KeysGateway:<key> <value>]...
```

The gateway validates the whole configuration first and reports every problem at once. Then it checks each KEK and
backend (at most 20 seconds per check). In Production mode an unsafe KEK or vault stops start-up; in Development mode it
is logged as a warning. An unreachable backend is logged as a warning in both modes.

| Exit code | Meaning |
|---|---|
| 0 | stopped normally, also when a stop signal arrives while the gateway is starting (event 6063) |
| 1 | invalid configuration (also a SQLite database that is corrupt or not a database); the problems are written to standard error and logged as event 6033. A restart cannot fix it, so the packaged systemd unit does not restart on it (`RestartPreventExitStatus`). Also a listener that may not bind its port (`access-denied`, event 6060): a port below 1024 without the right to bind it, or a port the system reserved |
| 70 | a background service of the gateway failed and stopped it (see the log), also during start-up, for example the KMIP listener when another process uses its port (event 6063), or ended by an unexpected cancellation while the gateway was running (event 6062); the packaged systemd unit and the Windows service recovery actions restart the gateway |
| 75 | the gateway could not start for a reason that a later start may not meet: a SQLite database that is busy or locked by another process, an I/O error, a full disk, or an unexpected exception (reported by its type only); a listener port that another process uses (`address-in-use`) or an address that is not on this machine yet (`address-not-available`), event 6060; the packaged systemd unit restarts the gateway, as for 70 |

An invalid configuration prints:

```text
Invalid KeysGateway configuration:
  - <problem>
  - <problem>
```

When every problem is one that a later start may not meet (exit code 75), the first line is
`KeysGateway could not start; a later start may succeed once the cause is gone:` instead. A SQLite store that cannot be
opened is reported as `<setting>: cannot open the SQLite database: SQLite error <code> (<description>)`, for example
`Backends:local:Store: cannot open the SQLite database: SQLite error 26 (file is not a database)`; never with a stack
trace.

When a listener cannot start, the gateway writes one line to standard error and logs it as event 6060 (Critical),
without a stack trace:

```text
KeysGateway could not start (address-in-use, IOException): Failed to bind to address http://127.0.0.1:8200: address already in use. The process ends with exit code 75.
```

The reason is `address-in-use`, `address-not-available`, `access-denied`, `socket-error`, `io-error` or `unexpected`.
The address and the system's error text are shown for socket and I/O errors only; for other exceptions only the type.

See [troubleshooting.md](troubleshooting.md#start-up-configuration-errors) for the messages.

Under systemd (`Type=notify`) and the Windows service manager (service name `KeysGateway`) the process integrates with
the service manager; elsewhere it runs in the foreground.

Example:

```sh
export KEYSGATEWAY_TOKEN_PEPPER=<pepper>
KeysGateway.Server --contentRoot /etc/keysgateway
```

Arguments that are not one of the commands below start the gateway.

## pepper create

```text
KeysGateway.Server pepper create [--out <file>]
```

Prints a new random pepper: 32 random bytes, base64-encoded, on one line. Exit code 0. It needs no configuration.

With `--out <file>`, nothing secret is printed: the pepper goes into a new file and the command prints only a message
naming the file. The missing parent directories are created (mode 0700 on Linux and macOS), and the file is created
exclusively, with mode 0600 on Linux and macOS; on Windows the file inherits the ACL of its directory, and a missing
parent directory inherits the ACL of its own parent, so create and protect the directory first (only the service account
and administrators should be able to read it). An existing file is never overwritten: the command
fails with exit code 2.

Store the value in a secret store and give it to the gateway and the `admin` commands in a file
(`Vault:TokenPepperFile`) or in `KEYSGATEWAY_TOKEN_PEPPER` (or the variable you configured). Every token hash and KMIP
credential hash depends on it: a new pepper means new hashes for every token and credential.

| Exit code | Meaning |
|---|---|
| 0 | pepper created |
| 2 | with `--out`: the file exists, cannot be written, or the option has no value; nothing is written over an existing file |

`pepper`, `token` and `kmip-credential` without `create` (or `kmip-credential create` without a username) print the
usage of the command and exit with 2; they never start the gateway.

## cert create

```text
KeysGateway.Server cert create --out-dir <dir> [--host <name-or-ip>]... [--client <name>] [--days <n>] [--ca-key <file>]
```

Makes certificates for a trial installation, as PEM files in `<dir>` (created if missing): `ca.pem`, `server.pem` and
`server.key`, and `client.pem` and `client.key`. The keys are ECDSA P-256 in PKCS#8 form, the certificates use SHA-256.
The server certificate and the client certificate are signed by a new certificate authority; `ca.pem` is that authority.
The command needs no configuration and makes no network call.

| Option | Meaning |
|---|---|
| `--out-dir <dir>` | where the files go (required) |
| `--host <name-or-ip>` | a host name or IP address that clients use to reach the gateway; repeat it for more. The first one is the subject of the server certificate. `localhost`, `127.0.0.1` and `::1` are always added |
| `--client <name>` | the common name of the client certificate (default `kmip-client`): up to 64 letters, digits, dots, dashes, underscores and spaces |
| `--days <n>` | how long the server and client certificates are valid, 1 to 3650 (default 365). The authority is valid for at least five years and always longer than they are |
| `--ca-key <file>` | keep the private key of the authority in this new file. Without it the key is discarded after the certificates are signed, so no more certificates can be made with this authority |

Use them like this: give `server.pem` and `server.key` to the gateway (`Kmip:CertificatePath`, `Kmip:CertificateKeyPath`,
and the same for the Vault API), put `ca.pem` in `Kmip:TrustedClientCaPaths` so that the gateway trusts the client
certificate, copy `client.pem` and `client.key` to the KMIP client, and make the client trust `ca.pem`. The command
prints the SHA-256 thumbprint and the common name of the client certificate, for a client rule (`CertificateSha256` or
`SubjectCommonName`). Every file is created exclusively (mode 0600 on Linux and macOS; on Windows it inherits the ACL of
its directory); an existing file is never overwritten, and then nothing is written. Private keys are never printed.

These certificates are for trials. Whoever has `--ca-key`'s file can make client certificates that the gateway trusts, so
keep it away from the gateway. For production, use certificates from your own certificate authority.

| Exit code | Meaning |
|---|---|
| 0 | the files were written |
| 2 | a usage error (a missing or invalid option or name), or a file that is to be written already exists; nothing is written |

## token create

```text
KeysGateway.Server token create [<pepper-variable>] [--pepper-file <file>]
```

Creates a random Vault token and computes its hash with the pepper. `<pepper-variable>` is the name of the environment
variable that holds the pepper; the default is `KEYSGATEWAY_TOKEN_PEPPER`. With `--pepper-file <file>` the pepper is
read from the file instead (a byte order mark and trailing whitespace are ignored) and the variable is not used. Use the
same pepper as the gateway.

Output (two lines; the token is shown only here):

```text
Token (give it to the client; it is not stored anywhere): kgt.<43-characters>
TokenHash (put this in the configuration):                <64-hex-characters>
```

Put the hash into `Vault:Tokens:<n>:TokenHash` and give the token to the client, for example in pg_tde's token file.
The token is never stored by the gateway; if it is lost, create a new one.

| Exit code | Meaning |
|---|---|
| 0 | token created |
| 2 | the pepper variable is not set, not valid base64, or shorter than 32 bytes (the message names the variable, never its value); nothing is printed on standard output |
| 2 | with `--pepper-file`: the file cannot be read, is empty, is not valid base64, or holds fewer than 32 bytes (the message names the file, never its content); `--pepper-file` has no value |

## kmip-credential create

```text
KeysGateway.Server kmip-credential create <username> [<pepper-variable>] [--pepper-file <file>]
```

Creates a random password for a KMIP header credential (a second factor on top of the client certificate) and computes
its hash. `<pepper-variable>` defaults to `KEYSGATEWAY_TOKEN_PEPPER`; it must name the variable the gateway uses for
`Kmip:CredentialPepperEnvironmentVariable`. With `--pepper-file <file>` the pepper is read from the file, as for
`token create`; it must be the file the gateway uses for `Kmip:CredentialPepperFile`.

Output:

```text
CredentialUsername:     <username>
Password (give it to the client; it is not stored anywhere): <password>
CredentialPasswordHash: <64-hex-characters>
```

Set `CredentialUsername` and `CredentialPasswordHash` on the client rule, and configure the client to send that username
and password. See [clients.md](clients.md#username-and-password-header-credentials).

| Exit code | Meaning |
|---|---|
| 0 | credential created |
| 2 | no username; the pepper variable is not set (`Set <variable> to the base64 pepper first (see 'pepper create').`), not valid base64, or shorter than 32 bytes; nothing is printed on standard output |
| 2 | with `--pepper-file`: the file cannot be read, is empty, is not valid base64, or holds fewer than 32 bytes |

## config init

```text
KeysGateway.Server config init --out <file> --backend <backend> --data-dir <dir> [options]
```

Writes a starter `appsettings.json` from non-secret inputs. The file holds no secret: certificates, keys and the pepper
are named by path, and the Vault tokens and KMIP client rules are left empty for you to add. It starts with `//`
comments that point to `appsettings.example.json`. The command needs no existing configuration and never connects to
anything. The file is created exclusively (the rules of `pepper create --out`): an existing file is never
overwritten unless you give `--force`, which replaces it atomically. Installers rely on this and never pass `--force`.

| Option | Meaning |
|---|---|
| `--out <file>` | the file to write (required) |
| `--backend <backend>` | `aws`, `azure`, `sqlite-aws`, `sqlite-azure` or `development` (required). `aws` and `azure` keep the material in Secrets Manager or Key Vault secrets; `sqlite-aws` and `sqlite-azure` keep it in a local SQLite database and use KMS or Key Vault only as the KEK; `development` uses the development protector |
| `--mode Production\|Development` | default `Production`; `development` implies `Development`, and combining it with `--mode Production` is a usage error |
| `--data-dir <dir>` | the directory of the databases (required): `meta.db` is the metadata store, and the SQLite backends add `material.db` and `backups` |
| `--namespace <id>` | the namespace to create; default `default` |
| `--aws-region <region>`, `--aws-kms-key <key>` | required for `aws` and `sqlite-aws`; the key is an ARN, id or alias |
| `--aws-prefix <prefix>` | the name prefix of the Secrets Manager records; default `keysgateway` |
| `--azure-key-id <uri>` | the Key Vault key URI, required for `azure` and `sqlite-azure` |
| `--azure-secrets-vault <uri>` | the Key Vault that holds the secrets, required for `azure` |
| `--azure-credential <kind>` | `ManagedIdentity` (default) or `ClientCertificate` |
| `--azure-tenant-id <id>`, `--azure-client-id <id>`, `--azure-certificate <file>` | required for `ClientCertificate`; `--azure-client-id` also selects a user-assigned managed identity |
| `--acknowledge-single-copy` | required for `sqlite-aws`, `sqlite-azure` and `development`: you accept that the local database is the only copy of the keys. Without it the command fails and explains why |
| `--kmip-port <n>` or `--no-kmip` | the KMIP port (default 5696), or disable the endpoint |
| `--vault-port <n>` or `--no-vault` | the Vault API port (default 8200), or disable it. A mount `tde` with the policy `WriteOnce` is written for the namespace |
| `--health-port <n>` or `--no-health` | the plain-HTTP probe port on 127.0.0.1 (default 8201), or disable the health endpoints |
| `--server-cert <file>`, `--server-key <file>` | the PEM server certificate and key, used by KMIP and the Vault API |
| `--client-ca <file>` | a PEM file of trusted client CAs; repeat it for more |
| `--pepper-file <file>` | sets both `Vault:TokenPepperFile` and `Kmip:CredentialPepperFile`; only the name is written, the file is not read |
| `--log-file <file>` | sets `Logging:File:Path` |
| `--force` | replace an existing `--out` file |

Paths are written exactly as you give them. A relative path is not made absolute: the server resolves it against the
content root when it reads the file (see [Configuration and environment](#configuration-and-environment)), so
`--data-dir ../data` in `config/appsettings.json` means the `data` folder next to `config`. An absolute path, a UNC path
or `~` is written unchanged. When one of the path options is relative, the command prints a note naming the options and
the folder they resolve against, because `--out` itself is relative to the current directory. A setting that is left out (for example `--server-cert`) is simply missing from the file,
and `config validate` reports it. The `development` backend needs the environment variable `KEYSGATEWAY_DEVELOPMENT_KEY` (a base64 key of 32 random
bytes) when the gateway starts; the command says so, and `config validate` reports its absence as the server does.

| Exit code | Meaning |
|---|---|
| 0 | the file was written |
| 2 | usage error: an unknown option, a missing or repeated option or value, a missing backend option, a development backend in Production mode, a missing `--acknowledge-single-copy`, or an existing file without `--force`; nothing is written |

## license check

```text
KeysGateway.Server license check [--contentRoot <dir>] [--KeysGateway:License:KeyFile <file>]
```

Checks the license key file as the server does at start-up (the file at `KeysGateway:License:KeyFile`, by default
`license.key` in the content root) and prints what it grants: the licensee, the license type, the seats, the major
versions, the updates and the term. The key itself is never printed. The command opens no database, starts no host and
writes no log events.

| Exit code | Meaning |
|---|---|
| 0 | the key is valid; the description is printed |
| 1 | there is no key file |
| 2 | usage error: an unknown command or argument |
| 3 | the key is refused, or the file cannot be used (unreadable, empty, too large); the reason is printed on standard error |

With no key file, the command prints "No license key found. The product may be used only for evaluation or under a
non-commercial license" on standard output and exits with 1: that is the normal state of a noncommercial or trial
installation, not an error of the command. A refusal prints the reason, the outcome's detail code and, for a file that
cannot be used, the exception type; the reasons are the same as in [If a key is refused](installation.md#if-a-key-is-refused), in the server's own words.
Like the server, the command only reports: nothing is enforced.

On Linux, run it as `sudo keysgateway license check`. The wrapper `keysgateway` adds `--contentRoot /etc/keysgateway`
and runs the command as the calling user, and `/etc/keysgateway/license.key` is readable by root and the group
`keysgateway` only, so an unprivileged user gets the reason "The license key file could not be read ..." (exit code 3,
the outcome is "unreadable") although the key is in place. Use `sudo`, or the account of the service. In a container,
run the command in the image with the configuration mounted ([Deployment](deployment.md#license-key)).

On Windows, the content root is the current directory unless `--contentRoot` is given, so in the installation folder
the command looks for `license.key` there and says "No license key found" although the service has a key. For an
installation made with the Windows installer, give the configuration folder, in an elevated Command Prompt (the folder
is readable by SYSTEM, Administrators and the service only):

```bat
"C:\Program Files\KeysGateway\KeysGateway.Server.exe" license check --contentRoot "%ProgramData%\KeysGateway\config"
```

In PowerShell write the folder as `"$env:ProgramData\KeysGateway\config"`.

## config validate

```text
KeysGateway.Server config validate [--contentRoot <dir>] [--environment <name>] [--KeysGateway:<key> <value>]...
```

Reads the configuration as the server does (see [Configuration and environment](#configuration-and-environment);
relative paths resolve against the content root) and runs every check of the server's start-up that needs no database,
store or network: required settings, types, namespaces, mounts, rules, ports, the Production mode rules, and that the
certificate, key, CA and pepper files (or variables) can be read. It prints every problem and nothing else is touched:
no database or backup directory is created, and no cloud service is contacted. It reports a directory that a setting
needs and that does not exist, for example the data directory. It does not check that the backends are reachable or
safe; the server does that when it starts (see [Start-up checks](configuration.md#start-up-checks-of-the-backends)).
It prints errors only: the warnings of the start-up (for example the plaintext cache being on, or a pepper set both as
a file and as a variable) are not shown, and appear in the log when the server starts.
The `Logging` section is not part of the gateway configuration and is ignored.

| Exit code | Meaning |
|---|---|
| 0 | the configuration is valid; the command prints `The configuration is valid.` |
| 1 | the configuration has problems; all of them are printed on standard error |
| 2 | usage error, for example an argument that is not a host option |

## admin

```text
KeysGateway.Server admin <command> [options] [--contentRoot <dir>] [--KeysGateway:<key> <value>]...
```

The `admin` commands run in their own process and read the gateway's configuration. They do not talk to a running
gateway. They need the same environment as the gateway: KEK access (cloud credentials or the development key), and the
token pepper when the Vault API is enabled, because the configuration is validated as at start-up. Unlike the gateway,
they skip the backend health checks.

Host options are `--contentRoot`, `--environment`, `--applicationName`, and any option that contains a colon, such as
`--KeysGateway:MetadataStores:primary:Path`. Each takes the next argument as its value. All other arguments belong to
the command.

Reports go to standard output. Problems and log messages go to standard error. Log messages also go to syslog and
the Event Log as the configuration sets them up for the gateway, but never to the gateway's log file (`Logging:File`):
the running gateway keeps that file open, and a second writer could corrupt or roll it. The start and the outcome of
each command are Information events 5380 and 5381 (see [operations.md](operations.md#logs-and-event-ids)).

| Exit code | Meaning |
|---|---|
| 0 | success |
| 1 | the command failed, or `check` found errors; also a database that is busy or locked by another process, which a later run may find free |
| 2 | usage or configuration error |
| 3 | done, but review the result: `check` found warnings only, or `rebuild-metadata` had failed records, conflicts or warnings |

Usage errors print the problem, for example `Unknown admin command '<name>'.`, `Unknown option '<option>'.`,
`Option '<option>' needs a value.`, `Option '<option>' is required.`, `Option '<option>' is given more than once.` or
`Namespace '<ns>' is not configured.`, and exit with 2.

### admin help

```text
KeysGateway.Server admin help
```

Prints the command summary. Exit code 0 (`help`, `--help` or `-h`). `admin` without a command prints the same text and
exits with 2.

### admin backup

```text
KeysGateway.Server admin backup --out <directory>
```

Backs up every SQLite metadata store and every SQLite material store with the SQLite online backup API, so it can run
while the gateway runs. The directory is created if needed (owner-only on Linux).

| Option | Required | Meaning |
|---|---|---|
| `--out <directory>` | yes | where the backup files go |

Files: `admin-metadata-<store>-<yyyyMMddTHHmmssZ>.db` and `admin-material-<backend>-<yyyyMMddTHHmmssZ>.db`.

Output, one line per store:

```text
metadata store '<store>': backed up to <file>
material store of backend '<backend>': backed up to <file>
material store of backend '<backend>': <provider>, relies on the backend's own backup and replication
```

A failed store prints `<store description>: backup failed: <message>` to standard error; the others are still backed
up, and the exit code is 1.

To restore a file: stop the gateway, delete the database's `-wal` and `-shm` files, and copy the backup over the
database file.

### admin check

```text
KeysGateway.Server admin check [--namespace <ns>]... [--deep] [--json <file>]
```

Verifies metadata MACs, indexes, names, and the links between metadata and material. It only reads. See
[operations.md](operations.md#consistency-check) for the checks and finding codes.

| Option | Required | Meaning |
|---|---|---|
| `--namespace <ns>` | no; repeatable | check only these namespaces (default: all) |
| `--deep` | no | also decrypt every live material record and compare its MAC; needs KEK unwrap rights, one KEK call per record |
| `--json <file>` | no | also write the full reports as JSON to a new file (owner-only on Linux); an existing file or a configured database path is refused |

Output per namespace:

```text
namespace <ns>: <n> committed, <n> provisional objects, <n> recovered, <n> name entries, <n> KV secrets with <n> versions, <n> material records, <n> verified: <n> errors, <n> warnings
  root key check value <check-value> (not pinned: set it as RootKeyCheck of this namespace)
  ERROR   <CODE>               <subject>  <message>
```

Objects are counted by registration status (`committed`, or `provisional` for interrupted registrations); `<n>
verified` appears only with `--deep`. The root key line appears when the
namespace has a root key; it ends with `(pinned)` when `RootKeyCheck` is set and matches. With errors, standard error
also gets `Consistency errors found.`

Exit codes: 0 clean, 1 errors, 2 usage or configuration error, 3 warnings only.

### admin rebuild-metadata

```text
KeysGateway.Server admin rebuild-metadata --namespace <ns> --target <new.db> [--report <file>] [--listing-delay <seconds>] [--passes <n>]
```

Re-creates one namespace's metadata from its material records into a new, empty SQLite file. Use it only after losing
the metadata store, and follow the procedure in [operations.md](operations.md#metadata-rebuild).

| Option | Required | Default | Meaning |
|---|---|---|---|
| `--namespace <ns>` | yes | | the namespace to rebuild |
| `--target <new.db>` | yes | | a new or empty file; not a configured metadata store |
| `--report <file>` | no | `<new.db>.rebuild-report.json` | the JSON report (a new file; names and paths, no material) |
| `--listing-delay <seconds>` | no | 30 | wait between listing passes, 0 to 3600 |
| `--passes <n>` | no | 5 | most listing passes until two agree, 2 to 100 |

Output:

```text
namespace <ns>: <n> objects and <n> KV secrets recovered into <new.db> from <n> material records (<n> listing passes); skipped <n> destroyed and <n> pending-deletion records; <n> failed verification; <n> conflicts.
Report: <file> (it lists names and paths; store it like the metadata).
Every recovered object is marked Recovered and has its creation-time state, names and groups; later changes are lost.
The rebuild created a new namespace root key. Its check value is <check-value>: set it as Namespaces:<ns>:RootKeyCheck.
Next: review the report, run 'admin check' with MetadataStores:<name>:Path pointing at the new file, then switch the gateway to it.
```

Refusals (exit code 2): `The target is a configured metadata store; rebuild into a new file.` and
`The target file '<path>' already exists; rebuild into a new file.` A failure during the rebuild prints
`The rebuild failed: <message>` and exits with 1. Exit code 3 means records failed verification, name conflicts were
resolved, or Transit keys were restored with `min_decryption_version` 1 (a line names how many; the report lists them
under `Warnings`).

## Examples

Create the secrets for a first installation:

```sh
KeysGateway.Server pepper create            # store the output as KEYSGATEWAY_TOKEN_PEPPER
export KEYSGATEWAY_TOKEN_PEPPER=<pepper>
KeysGateway.Server token create             # hash into Vault:Tokens, token to the client
KeysGateway.Server kmip-credential create <username>
```

Back up and check from a scheduler:

```sh
KeysGateway.Server admin backup --out /var/backups/keysgateway --contentRoot /etc/keysgateway
KeysGateway.Server admin check --json /var/log/keysgateway/check-<date>.json --contentRoot /etc/keysgateway
```

Run the admin commands in the container image against the live volumes:

```sh
docker run --rm --read-only --cap-drop ALL \
  -v <config-volume>:/etc/keysgateway:ro -v <data-volume>:/var/lib/keysgateway \
  -e KEYSGATEWAY_TOKEN_PEPPER=<pepper> \
  <image> admin check --deep
```

Check a different metadata file without editing the configuration:

```sh
KeysGateway.Server admin check --KeysGateway:MetadataStores:<store>:Path <other.db>
```
