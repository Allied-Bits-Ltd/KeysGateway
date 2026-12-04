# Command-line reference

Everything is one executable, `KeysGateway.Server` (`KeysGateway.Server.exe` on Windows). In the container image the
entry point is `dotnet /app/KeysGateway.Server.dll`, so the same arguments follow the image name.

| Command | Purpose |
|---|---|
| `KeysGateway.Server` | run the gateway |
| `KeysGateway.Server pepper create [--out <file>]` | create a random token pepper, printed or written to a new owner-only file |
| `KeysGateway.Server token create` | create a Vault token and its hash |
| `KeysGateway.Server kmip-credential create <username>` | create a password and hash for a KMIP header credential |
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
| 0 | stopped normally |
| 1 | invalid configuration; the problems are written to standard error |

An invalid configuration prints:

```text
Invalid KeysGateway configuration:
  - <problem>
  - <problem>
```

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
| 2 | the pepper variable is not set, not valid base64, or shorter than 32 bytes; nothing is printed on standard output |
| 2 | the pepper variable is not set: `Set <variable> to the base64 pepper first (see 'pepper create').` |
| 2 | with `--pepper-file`: the file cannot be read, is empty, is not valid base64, or holds fewer than 32 bytes |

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

Reports go to standard output. Problems and log messages go to standard error.

| Exit code | Meaning |
|---|---|
| 0 | success |
| 1 | the command failed, or `check` found errors |
| 2 | usage or configuration error |
| 3 | done, but review the result: `check` found warnings only, or `rebuild-metadata` had failed records or conflicts |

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
`The rebuild failed: <message>` and exits with 1. Exit code 3 means records failed verification or name conflicts were
resolved.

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
