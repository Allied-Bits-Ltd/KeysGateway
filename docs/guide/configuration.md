# Configuration reference

This page lists every setting of the KeysGateway server: its type, default, allowed values, validation and whether it
changes without a restart. For how to install and run the server, see [Deployment](deployment.md). For the ideas
behind namespaces, backends and the root key, see [Concepts](concepts.md).

All gateway settings live under the `KeysGateway` section. Logging uses the standard .NET `Logging` section.

## Where the configuration comes from

The server uses standard .NET configuration. It reads these sources in this order; a later source overrides an earlier
one:

1. `appsettings.json` in the content root.
2. `appsettings.{Environment}.json` in the content root, where `{Environment}` is the .NET host environment.
3. User secrets, only when the .NET host environment is `Development`.
4. Environment variables.
5. Command-line arguments.

**Content root.** By default it is the current directory. Set it with `--contentRoot <dir>`. The container image sets
it to `/etc/keysgateway` (see [Deployment](deployment.md#container-image)).

**Host environment is not the gateway mode.** The .NET host environment (`ASPNETCORE_ENVIRONMENT` or
`DOTNET_ENVIRONMENT`, default `Production`) only selects which `appsettings.{Environment}.json` file is read and
whether user secrets are read. The gateway's own security rules depend on `KeysGateway:Mode`, described below.

**Paths.** Relative paths in the configuration (database files, certificates, backup directories) are resolved against
the content root, not the process's current directory. A Windows service runs with `C:\Windows\System32` as its
current directory, so pass `--contentRoot`; the container image sets the content root to `/etc/keysgateway`. Absolute
paths are used as they are. Arguments of admin commands (`--out`, `--target`, `--report`) are not configuration and
are resolved against the current directory.

**JSON comments** are allowed in `appsettings.json`. The annotated example
[`appsettings.example.json`](../../src/KeysGateway.Server/appsettings.example.json) uses them.

**Case.** Configuration keys are not case-sensitive. Most values are: type names (`Sqlite`, `AwsKms`, ...),
permissions, write policies, destroy modes and `RevocationMode` must be spelled exactly as shown. The exceptions are
`Mode` and `AzureCredential:Kind`, which ignore case. Namespace identifiers must be lowercase.

### Environment variables and command-line overrides

Any setting can be overridden with the standard .NET syntax.

| Source | Syntax | Example |
|---|---|---|
| Environment variable | sections joined with `__` | `KeysGateway__Vault__Url=https://0.0.0.0:8200` |
| Environment variable, list item | index as a section | `KeysGateway__Kmip__TrustedClientCaPaths__0=<path-to-client-ca.pem>` |
| Environment variable, dictionary entry | key as a section | `KeysGateway__Namespaces__pg-a__RootKeyCheck=<check-value>` |
| Command line | `--Section:Key value` or `--Section:Key=value` | `--KeysGateway:Mode Development` |

The `admin` commands accept the same `--KeysGateway:<key> <value>` overrides and `--contentRoot <dir>` (see
[Command-line reference](cli.md)).

Some shells cannot set environment variable names that contain a hyphen, such as a namespace `pg-a`. Use the command
line or the JSON file for those settings.

**ASP.NET Core's own listener settings are not used.** The gateway listens only on `Vault:Url`, `Health:Url` and the
KMIP port. It does not read Kestrel's configuration, and start-up fails with a configuration error when any of these is
set: `Kestrel:Endpoints`, `Kestrel:EndpointDefaults` or `Kestrel:Certificates` (also as `Kestrel__Endpoints__...`
environment variables), `preferHostingUrls` set to `true` (`ASPNETCORE_PREFERHOSTINGURLS`), and
`ASPNETCORE_FORWARDEDHEADERS_ENABLED` set to `true`. Such settings would add plain-HTTP listeners for the Vault API,
replace the gateway's own listeners with their TLS policy, or let a client choose the address recorded in the audit
trail. `urls`, `ASPNETCORE_URLS` and `ASPNETCORE_HTTP_PORTS` (set by the container base image) are ignored.

A value that cannot be read as its setting's type (`"Interval": "30s"`, `"MaxConnections": "lots"`) is a configuration
error at start-up (exit code 1). In a configuration changed while the gateway runs, it is reported (event 6002) and the
running settings stay. The message names the setting, never the value.

## How secrets are supplied

Configuration files hold no secrets. They hold only hashes, file paths and the names of environment variables.

| Secret | Where it comes from |
|---|---|
| License key | The file `license.key` in the content root, or the file named by [`License:KeyFile`](#license). The configuration holds only the path; the file holds the key and is not read by anything but the license check. |
| Vault token pepper | The file named by `Vault:TokenPepperFile` (base64, at least 32 bytes; a UTF-8 byte order mark and trailing whitespace are ignored), or, if no file is set, the environment variable named by `Vault:TokenPepperEnvironmentVariable` (default `KEYSGATEWAY_TOKEN_PEPPER`). If both are set, the file is used and the gateway logs a start-up warning. Create it with `KeysGateway.Server pepper create` (`--out <file>` writes a new file, owner-only on Linux and Unix; on Windows it inherits the ACL of its folder, so protect the folder). Required whenever the Vault API is enabled, in both modes. |
| KMIP credential pepper | The file named by `Kmip:CredentialPepperFile`, or, if no file is set, the environment variable named by `Kmip:CredentialPepperEnvironmentVariable` (default `KEYSGATEWAY_TOKEN_PEPPER`, the same pepper). The file wins if both are set. Required only if a client rule has a credential. |
| Vault tokens | Only their keyed hash is configured (`Vault:Tokens:TokenHash`). `KeysGateway.Server token create` prints the token once and its hash. |
| KMIP client-rule passwords | Only their keyed hash is configured (`CredentialPasswordHash`). `KeysGateway.Server kmip-credential create <username>` prints the password once and its hash. |
| TLS private keys | PEM files referenced by path (`CertificateKeyPath`). The key must not be encrypted; protect it with file permissions. |
| Development key | The environment variable named by `Protector:DevelopmentKeyEnvironmentVariable`: base64, exactly 32 bytes. Development mode only. |
| AWS credentials | The AWS SDK default credential chain: environment variables, shared profile, web identity (IRSA), ECS task role, EC2 instance profile. There are no AWS key settings. |
| Azure credentials | A managed identity, workload identity or client certificate (`AzureCredential`). Client secrets are not supported. Workload identity reads its settings from the environment variables the Azure SDK defines (for example `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_FEDERATED_TOKEN_FILE`) unless `ClientId` and `TenantId` are set. |

`Vault:TokenPepperFile` and `Kmip:CredentialPepperFile` are independent: neither is a default for the other. Setting
only `Vault:TokenPepperFile` leaves the KMIP credential pepper to `Kmip:CredentialPepperEnvironmentVariable`, so if a
client rule has a credential, point both settings at the same file.

A pepper file is preferable to an environment variable: the file can be given to the service alone (see
[Deployment](deployment.md)), while the environment of a service is visible to more accounts than its files. Keep the
file in a directory only the service account and administrators can read; a relative path resolves against the content
root. The messages about the file name its path, never its content. A pepper file larger than 64 KiB is refused
(usually a wrong path), and on Linux and macOS a file that its group or other users can read or change gives a start-up
warning. On Linux, so does a file owned by another user than the service account or root: that user could change its
mode and replace the pepper.

The token hashes and KMIP password hashes are HMAC-SHA-256 values keyed with the pepper. If you change the pepper,
every configured `TokenHash` and `CredentialPasswordHash` stops matching, and you must create new tokens and passwords.

The command-line tools are described in the [Command-line reference](cli.md).

## Mode: Development and Production

`KeysGateway:Mode` is `Production` by default. The value `Development` (any case) selects Development mode; every
other value, including a misspelling, means Production.

These are all the differences between the two modes:

| Check | Production | Development |
|---|---|---|
| `InMemory` metadata store | refused | allowed |
| `InMemory` material store | refused | allowed |
| `Development` key protector | refused (not production grade) | allowed |
| `SqliteMaterial` without `BackupDirectory` | refused | allowed (no scheduled backups) |
| Vault API over plain `http://` | refused | allowed (HTTP/1.1 only) |
| Azure credential kinds `AzureCli` and `Default` | refused | allowed |
| A backend reported Unsafe at start-up (see [Start-up checks](#start-up-checks-of-the-backends)) | refused | warning |
| A SQLite database file created new and empty at start-up | warning | no message |

Everything else applies in both modes. In particular, the KMIP endpoint always needs a server certificate and at least
one client CA, and the Vault API always needs the token pepper.

A Production deployment therefore needs a cloud key protector (`AwsKms` or `AzureKeyVaultKey`). The material store can
be a cloud store or, with its safeguards, `SqliteMaterial`.

In Development mode the server logs a start-up warning (event 5302) that says so, every time it starts.

## Start-up errors

The server validates the configuration before it starts listening. It runs the checks that need no database, store or
network first, collects every problem they find and prints them together to standard error, then exits with code 1:

```text
Invalid KeysGateway configuration:
  - Vault: the token pepper environment variable 'KEYSGATEWAY_TOKEN_PEPPER' is not set.
  - Namespaces:pg-a: unknown or invalid backend 'aws'.
```

Problems that need a database or store (for example a SQLite database that cannot be opened) are reported only after
the offline problems are fixed, so a second start can print new messages. `KeysGateway.Server config validate` runs the
offline checks without starting anything (see [config validate](cli.md#config-validate)); it prints the errors, not the
warnings, which appear in the log when the server starts. A directory that a setting needs and that does not exist
(for example the data directory) is an error, because the server does not create it.

Names and lists are checked as well: permissions, write policies and revocation modes must be given by name (a number
such as `"255"` or a comma-separated list is refused); token, client-rule and mount names must be set and unique; two
tokens may not have the same `TokenHash`; a token's `Mounts` may name only configured mounts of the token's own
namespace; and no mount path may lie inside another (`a` and `a/data`).

The validation messages are quoted in the tables below. For their causes, see [Troubleshooting](troubleshooting.md).

## Start-up checks of the backends

After the configuration is valid, the server runs one health check on every material store and key protector, with a
20-second timeout each:

| Result | Production | Development |
|---|---|---|
| Healthy | starts | starts |
| Unsafe (for example a KMS key that is not enabled, or a Key Vault without purge protection) | refuses to start | starts with a warning |
| Degraded (unreachable, throttled, timed out) | starts with a warning | starts with a warning |

The checks per backend are listed under [Store](#backendsnamestore) and [Protector](#backendsnameprotector). The same
checks run every `Health:Interval` afterwards, whether or not `/health/ready` is served (see [`Health`](#health)).

## Reload without restart

The server watches its configuration. When `appsettings.json` changes, or when a certificate or CA file named in the
reloadable settings changes (checked every 30 seconds by last-write time), it rebuilds these settings and swaps them in:

| Setting | Effect of a change |
|---|---|
| `Kmip:CertificatePath`, `Kmip:CertificateKeyPath` | new KMIP connections use the new certificate |
| `Kmip:TrustedClientCaPaths` | new KMIP connections are validated against the new CA set |
| `Kmip:RevocationMode` | new KMIP connections are checked with the new mode |
| `Kmip:CredentialPepperEnvironmentVariable`, `Kmip:CredentialPepperFile` | the next request checks header credentials with the pepper from the newly named variable or file. The variable's value itself is read from the process environment, which does not change while it runs; the file is read again, and a change of its content (last-write time) triggers a reload too |
| `Kmip:ClientRules` | open KMIP connections re-match their certificate against the new rules at their next request; new connections use them at once |
| `Vault:CertificatePath`, `Vault:CertificateKeyPath` | new TLS handshakes use the new certificate (only if the Vault API was started with `https`) |
| `Vault:Tokens` | the next request uses the new token list |
| `License:KeyFile` | the license key is checked again, from the new path (it is also checked when the key file itself changes) |

Rules for a reload:

- The new settings are validated exactly as at start-up. If anything is wrong, nothing is changed, the running
  settings stay, and the problems are logged (event 6002).
- A successful reload is logged with the number of client rules and tokens (event 6001).
- Every other setting needs a restart. If one of them changed, the server logs a warning once (event 6003) and keeps
  running with the old value.
- Environment variables and command-line arguments cannot change while the process runs. To change the pepper, restart.

## Settings reference

In the tables, `<name>` and `<id>` stand for dictionary keys that you choose. "Reload" says whether a change applies
without a restart.

### Top level

| Setting | Type | Default | Description | Reload |
|---|---|---|---|---|
| `Mode` | string | `Production` | `Production` or `Development`. See [Mode](#mode-development-and-production). | no |
| `MetadataStores` | dictionary | empty | Metadata stores by name. See [`MetadataStores`](#metadatastoresname). | no |
| `Backends` | dictionary | empty | Backends (material store plus key protector) by name. See [`Backends`](#backendsname). | no |
| `Namespaces` | dictionary | empty | Namespaces by identifier. See [`Namespaces`](#namespacesid). | no |
| `Kmip` | object | | The KMIP endpoint. See [`Kmip`](#kmip). | partly |
| `Vault` | object | | The Vault-compatible API. See [`Vault`](#vault). | partly |
| `ReconcileInterval` | time span | `00:05:00` | How often the reconciler runs in every namespace: it abandons interrupted registrations, removes their orphaned material, and retires the material of destroyed objects according to the destroy policy. The first run is at start-up. 10 seconds to 1 day. | no |
| `RateLimit` | object | | Per-principal rate limit. See [`RateLimit`](#ratelimit). | no |
| `Health` | object | | Health endpoints. See [`Health`](#health). | no |
| `Cache` | object | | Plaintext cache. See [`Cache`](#cache). | no |
| `Localization` | object | | The language of the messages. See [`Localization`](#localization). | no |
| `License` | object | | Where the license key file is. See [`License`](#license). | yes |

Time spans use the .NET format `[d.]hh:mm:ss`, for example `00:00:30` for 30 seconds.

### `MetadataStores:<name>`

A metadata store keeps names, states, attributes and the wrapped namespace root key. Several namespaces can share one
store.

| Setting | Type | Default | Description |
|---|---|---|---|
| `Type` | string | `Sqlite` | `Sqlite`, or `InMemory` (Development only; lost at every restart). |
| `Path` | string | none | `Sqlite`: the database file. Required. The file is created if it does not exist. |

Validation and behaviour:

- `Sqlite` needs `Path` ("Path is required."). A file that cannot be opened gives "cannot open the SQLite database".
- The file must be on a local disk. Paths that are recognizably on a network file system (UNC paths and mapped network
  drives on Windows; NFS, SMB/CIFS and similar mounts on Linux) are refused. This check is best effort.
- On Linux the database file is created with owner-only permissions (0600).
- Before the schema of an existing database is upgraded, the server writes a backup next to it, named
  `<path>.pre-schema-v<N>-<timestamp>.bak`.
- In Production mode, creating a new, empty database logs a warning, because it usually means that a volume is not
  mounted or the path is wrong.

Reload: no.

### `Backends:<name>`

A backend is a material store plus the key protector (KEK) that wraps the data keys of the records in it.

| Setting | Type | Description |
|---|---|---|
| `Store` | object | The material store. See [Store](#backendsnamestore). |
| `Protector` | object | The key protector. See [Protector](#backendsnameprotector). |
| `AzureCredential` | object | How this backend authenticates to Azure, used by the Azure store and the Azure protector. See [AzureCredential](#backendsnameazurecredential). |

The store and the protector are independent. For example, `SqliteMaterial` with `AwsKms` keeps the material locally
and wraps it with a KMS key.

Reload: no.

#### `Backends:<name>:Store`

| Setting | Type | Default | Applies to | Description |
|---|---|---|---|---|
| `Type` | string | `InMemory` | all | `AwsSecretsManager`, `AzureKeyVaultSecrets`, `SqliteMaterial`, or `InMemory` (Development only). |
| `CacheCapacity` | integer | `10000` | all | Number of encrypted records cached in memory. 0 or less turns the cache off. The cache holds ciphertext only, at most 64 MiB in total; records larger than 64 KiB are not cached. |
| `Region` | string | none | `AwsSecretsManager` | AWS Region system name, for example `<region>`. Required. |
| `Prefix` | string | `keysgateway` (AWS), `kg` (Azure) | `AwsSecretsManager`, `AzureKeyVaultSecrets` | Name prefix of the stored records. |
| `KmsKeyId` | string | none | `AwsSecretsManager` | The KMS key that Secrets Manager itself uses to encrypt the secrets (key id, ARN or alias). Empty means the account's `aws/secretsmanager` key. This is separate from the gateway's own protector. |
| `VaultUri` | string | none | `AzureKeyVaultSecrets` | The vault URI, for example `https://<vault-name>.vault.azure.net/`. Required; must be `https`. |
| `Path` | string | none | `SqliteMaterial` | The SQLite database file. Required. Use a different file from the metadata database. |
| `AcknowledgeSingleCopy` | boolean | `false` | `SqliteMaterial` | Must be `true`. Confirms that this database is the only copy of the key material, so losing it loses every key. |
| `BackupDirectory` | string | none | `SqliteMaterial` | Directory for scheduled backups. Required in Production mode. |
| `BackupInterval` | time span | `01:00:00` | `SqliteMaterial` | How often the database is backed up. At least one minute. |
| `BackupRetention` | integer | `48` | `SqliteMaterial` | How many scheduled backups of this backend are kept. Only backups the gateway made and recorded in the material database are counted and deleted. At least 1. |

**`AwsSecretsManager`.** Each record is one secret named `{Prefix}/{namespace}/{recordId}`, created once and never
changed. A record holds ciphertext and wrapped keys only.

- `Prefix`: 1 to 256 characters of ASCII letters, digits and `/_+=.@-`; it must not start or end with `/` or contain
  `//`.
- Start-up and readiness check: one `ListSecrets` call filtered by the prefix. Access denied is reported as Unsafe (in
  Production the gateway then does not start, so grant `secretsmanager:ListSecrets`); any other failure, expired or
  missing credentials included, as Degraded.
- Validation: "Region is required."

**`AzureKeyVaultSecrets`.** Each record is one secret named `{Prefix}-{namespace}-{recordId}`, with the payload in
base64.

- `Prefix`: 1 to 36 ASCII letters or digits. A hyphen is not allowed, because namespace identifiers contain hyphens and
  names could collide in a shared vault. Key Vault names ignore case, so prefixes that differ only in case also
  collide.
- Deletion uses the vault's soft-delete retention (7 to 90 days, set when the vault was created); the gateway cannot
  change it.
- Start-up and readiness check: reads one page of secret properties. Access denied (401 or 403) is reported as Unsafe;
  throttling, timeouts and network failures as Degraded.
- Validation: "VaultUri must be an https URI."

**`SqliteMaterial`.** Keeps the encrypted records in a local SQLite database. The key protector is still the KEK, so
the database file alone reveals no keys. But it is the only copy of every key: the metadata-rebuild tool cannot help if
it is lost.

- The same local-disk rule as for the metadata store applies.
- `BackupDirectory` must not be the database's own directory, and each `SqliteMaterial` backend needs its own backup
  directory.
- Scheduled backups start at start-up and are named `material-<backend>-<yyyyMMddTHHmmssZ>.db`. Only files with
  exactly that name pattern are pruned, so other files in the directory are never deleted. A failed backup is logged
  as an error (event 5102).
- Each `SqliteMaterial` backend is backed up on its own `BackupInterval`.
- Validation messages: "SqliteMaterial keeps the only copy of the key material; set AcknowledgeSingleCopy to true to
  confirm", "Path is required.", "BackupDirectory is required for SqliteMaterial in Production mode.", "BackupDirectory
  must not be the database's own directory.", "BackupRetention must be at least 1 and BackupInterval at least one
  minute.", "BackupDirectory is used by another SqliteMaterial backend; give each backend its own."

**`InMemory`.** Development only. Everything is lost when the process stops.

Reload: no.

#### `Backends:<name>:Protector`

| Setting | Type | Default | Applies to | Description |
|---|---|---|---|---|
| `Type` | string | `Development` | all | `AwsKms`, `AzureKeyVaultKey`, or `Development` (Development mode only). |
| `Region` | string | none | `AwsKms` | AWS Region system name. Required. |
| `KeyId` | string | none | `AwsKms`, `AzureKeyVaultKey` | `AwsKms`: a key ARN, key id, alias name (`alias/<kek-alias>`) or alias ARN. `AzureKeyVaultKey`: the https URI of the Key Vault key, for example `https://<vault-name>.vault.azure.net/keys/<kek-name>`. Required. |
| `AllowedKeyArns` | list of strings | empty | `AwsKms` | Further KMS key ARNs whose records may still be unwrapped, for example the previous KEK during a migration. Full key ARNs only (`arn:...:key/...`), not aliases or key ids. |
| `Algorithm` | string | `RSA-OAEP-256` | `AzureKeyVaultKey` | `RSA-OAEP-256` (RSA keys) or `A256KW` (oct-HSM keys, in Premium vaults or Managed HSM). `A256KW` is recommended (see [Security](security.md)). |
| `DevelopmentKeyEnvironmentVariable` | string | none | `Development` | Name of an environment variable that holds a base64 key of exactly 32 bytes. |

**`AwsKms`.** Wraps each data key with KMS `Encrypt` and unwraps it with `Decrypt` (`SYMMETRIC_DEFAULT`). The namespace
and purpose are sent as the KMS encryption context (`kg:ns`, `kg:purpose`), so they are bound to the ciphertext and
appear in CloudTrail.

- Key pinning: the configured key (an alias too) is resolved to its key ARN once, at the start-up check. New data keys
  are wrapped with that ARN, never with the alias, and a wrap answered with any other key is discarded (event 8036).
  Every wrapped key records the ARN, and unwrap accepts only the resolved key plus `AllowedKeyArns`; records that name
  any other KMS key are refused before KMS is called. If the alias is later moved to another key, the readiness check
  reports Unsafe (event 8037) and the gateway keeps using the resolved key until it is restarted. Automatic KMS key
  rotation keeps the same ARN, so it needs no change here.
- Start-up and readiness check: `DescribeKey`. Unsafe if the key is not `Enabled`, is not a symmetric
  `ENCRYPT_DECRYPT` key with spec `SYMMETRIC_DEFAULT`, has imported key material that expires, does not exist or is
  not visible, the gateway is denied access, or an alias now names another key. After an alias was moved, the state
  checks apply to the key the gateway resolved at start-up, which still wraps new data keys, not to the alias's new
  target. Other failures, expired or missing credentials included, are Degraded.
- Endpoints: the KMS and Secrets Manager clients ignore `AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_KMS`,
  `AWS_ENDPOINT_URL_SECRETS_MANAGER` and `endpoint_url` in the shared AWS configuration file, so that a leftover
  emulator setting cannot send data keys elsewhere. Only the region's public endpoint is used. The AWS SDK's credential
  providers (web identity and IRSA, profiles with `role_arn`, SSO) create STS and SSO clients of their own, which
  follow such settings and cannot be told otherwise. So the AWS backends do not start (a configuration error) while
  `AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_STS`, `AWS_ENDPOINT_URL_SSO` or `AWS_ENDPOINT_URL_SSO_OIDC` is set, or while
  the active profile, or a `source_profile` it names, has `endpoint_url` or a `services` section with an `sts` or `sso`
  endpoint. Remove the setting, or set `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true`, which makes every AWS SDK client in
  the process ignore configured endpoints.
- The gateway cannot read the key policy. Deny `kms:ScheduleKeyDeletion` and `kms:DisableKey` to its role yourself
  (see [Deployment](deployment.md#aws)).
- Validation: "Region and KeyId are required.", "AllowedKeyArns must contain full KMS key ARNs (arn:...:key/...), not
  aliases or key ids."

**`AzureKeyVaultKey`.** Wraps each data key with the Key Vault key. Neither algorithm accepts additional data, so the
gateway binds the namespace and purpose itself, inside the wrapped plaintext.

- **Recommended: pin a version.** A versioned `KeyId`
  (`https://<vault-name>.vault.azure.net/keys/<kek-name>/<version>`, the version being 32 hexadecimal digits) wraps
  and health-checks only that version, and a wrap answered with another version is refused (event 8161). To rotate,
  create the new version, change `KeyId` and restart; records wrapped under older versions still unwrap.
- A versionless `KeyId` wraps with the current key version, and follows a new version at the next health check. Anyone
  who can create or import a version of the key (`keys/create`, `keys/import`, `keys/rotate`, for example Key Vault
  Crypto Officer) then chooses the key that new data keys are wrapped under, without being able to unwrap. Each change
  of the current version is logged as a warning (event 8160).
- The versioned identifier is recorded in every wrapped key, and unwrap uses exactly that version. Unwrap rebuilds the
  identifier from the configured vault and key name and the recorded version, and refuses a record that names another
  key, vault or port, or has a malformed version, a query or extra path segments.
- For RSA keys, the SDK fetches the public key and wraps locally; unwrap always runs in the vault.
- Start-up and readiness check: reads the key. Unsafe if the key is disabled, expired or not yet valid, does not permit
  both `wrapKey` and `unwrapKey`, has a type that does not match `Algorithm`, if the vault does not report its recovery
  level, or if purge protection is off. A missing key and access denied are also Unsafe. Throttling, timeouts and
  network failures are Degraded.
- Validation: "KeyId must be the https URI of a Key Vault key." An unknown algorithm is refused.

**`Development`.** A local AES key, for development and tests only. It is not production grade and is refused in
Production mode.

- Without `DevelopmentKeyEnvironmentVariable`, the key is random for each process. Everything it wrapped becomes
  unreadable after a restart, even if the stores are persistent.
- If the variable is named but not set or empty, or its value is not 32 bytes of base64, the server does not start:
  "the development key environment variable '...' is not set." or "the development key in '...' must be 32 bytes,
  base64-encoded."

Reload: no.

#### `Backends:<name>:AzureCredential`

Used by `AzureKeyVaultSecrets` and `AzureKeyVaultKey` in the same backend. Client secrets are not supported.

| Setting | Type | Default | Description |
|---|---|---|---|
| `Kind` | string | `ManagedIdentity` | `ManagedIdentity`, `WorkloadIdentity`, `ClientCertificate`, or the development-only `AzureCli` and `Default` (`DefaultAzureCredential`). Not case-sensitive. |
| `ClientId` | string | none | `ManagedIdentity`: the client id of a user-assigned identity (empty means the system-assigned identity). `WorkloadIdentity`: optional, otherwise read from the environment. `ClientCertificate`: required, the application id. |
| `TenantId` | string | none | `WorkloadIdentity`: optional. `ClientCertificate`: required. |
| `CertificatePath` | string | none | `ClientCertificate`: required. A PEM file, or a PFX file without a password, holding the certificate and its private key. Checked at start-up like a pepper file: it must be readable, not empty and at most 64 KiB; on Linux and macOS a file that its group or others may read or change is a start-up warning (`chmod 600`, owned by the service account). |

Validation: "the Azure credential kind '...' is for development only; use ManagedIdentity, WorkloadIdentity or
ClientCertificate." (Production mode). An unknown kind or a missing required field is a start-up error.

Reload: no.

### `Namespaces:<id>`

A namespace is the unit of isolation: it binds one backend and one metadata store, and it has its own root key. The
identifier is 1 to 63 characters of lowercase letters, digits and single hyphens. It must start with a letter and
must not end with a hyphen.

| Setting | Type | Default | Description |
|---|---|---|---|
| `Backend` | string | none | Name of a backend under `Backends`. Required. |
| `MetadataStore` | string | none | Name of a store under `MetadataStores`. Required. |
| `AllowDestroy` | boolean | `false` | Whether objects in this namespace can be destroyed (KMIP Destroy, Vault destroy and metadata delete). The principal also needs the `Destroy` permission. |
| `DestroyPolicy` | object | Grace, 30 days | What happens to the material of destroyed objects. See below. |
| `AllowGetWhenDeactivated` | boolean | `true` | Whether KMIP Get returns the material of Deactivated and Compromised objects. pg_tde needs this to read data encrypted with an old key. |
| `RootKeyCheck` | string | none | The expected root-key check value: 32 lowercase hexadecimal characters. See below. |

**`DestroyPolicy`:**

| Setting | Type | Default | Description |
|---|---|---|---|
| `Mode` | string | `Grace` | `Grace`: wait `Days`, then ask the backend to delete the material with its recovery window. `Immediate`: ask the backend at once, with its recovery window. `Purge`: force-delete at once, without backend recovery. |
| `Days` | integer | `30` | Days the gateway waits before requesting deletion (`Grace` only). 0 to 3650. |
| `BackendRecoveryDays` | integer | `7` | Recovery window requested from the backend (`Grace` and `Immediate`). 0 to 90. Secrets Manager clamps it to 7 to 30 days. Key Vault ignores it and uses the vault's own retention period. The material of abandoned registrations always gets at least 7 days, also with 0 or `Purge`. |

A destroyed object is refused at once in every mode; the policy only decides when the material record is deleted.
With `Purge` on Azure, a vault with purge protection keeps the secret soft-deleted until its retention period ends; the
object then records that date as the end of the material's recovery period, and event 8120 is logged. When a
backend refuses a deletion while the record still exists (an AWS secret already scheduled for deletion), the object
does not record the deletion as done; the reconciler retries and logs event 1008.

**`RootKeyCheck`.** Each namespace has a root key, wrapped by the KEK and stored in the metadata store. It is created
on the first request in the namespace. While `RootKeyCheck` is not set, the server logs the check value once per
process as a warning (event 1010):

```text
The root key of namespace pg-a is not pinned. To detect a replaced root key document, set RootKeyCheck of this namespace to <check-value>
```

`admin check` also prints it. Once you set it:

- a root key document that does not match makes the namespace refuse requests and fail readiness;
- a missing root key document is refused too, instead of a new root key being created.

`admin rebuild-metadata` creates a new root key on purpose and prints its new check value. Set that value before you
switch the gateway to the rebuilt store. See [Operations](operations.md).

Validation messages: "invalid namespace identifier (lowercase letters, digits and single hyphens, 1-63 characters).",
"unknown or invalid backend '...'.", "unknown or invalid metadata store '...'.", "Days must be 0-3650 and
BackendRecoveryDays 0-90.", "unknown Mode '...' (Grace, Immediate or Purge).", "RootKeyCheck must be the 32-character
lowercase hexadecimal value the gateway logs or 'admin check' prints." A namespace whose backend or metadata store
failed its own validation is reported as unknown or invalid.

Reload: no. Namespaces, including `RootKeyCheck`, need a restart.

### `Kmip`

The KMIP endpoint: TTLV over TLS 1.2 or 1.3 with mandatory client certificates.

| Setting | Type | Default | Description | Reload |
|---|---|---|---|---|
| `Enabled` | boolean | `true` | Whether the KMIP listener runs. | no |
| `Address` | string | `::` | Listen address: an IP address literal. `::` listens on all IPv6 and IPv4 addresses; `0.0.0.0` on all IPv4 addresses. Host names are not accepted. | no |
| `Port` | integer | `5696` | TCP port, 1 to 65535. | no |
| `CertificatePath` | string | none | Server certificate, PEM. Required. | yes |
| `CertificateKeyPath` | string | none | Server private key, PEM, not encrypted. Required. | yes |
| `TrustedClientCaPaths` | list of strings | empty | PEM files with the CA certificates that may issue client certificates. A file may hold several certificates. At least one CA is required. | yes |
| `ClientRules` | list | empty | Map client certificates to namespaces and permissions. See [`Kmip:ClientRules`](#kmipclientrules). | yes |
| `CredentialPepperEnvironmentVariable` | string | `KEYSGATEWAY_TOKEN_PEPPER` | Environment variable with the base64 pepper (at least 32 bytes) for client-rule credential hashes. Read only if a rule has a credential, and only if `CredentialPepperFile` is not set. | yes |
| `CredentialPepperFile` | string | none | File with the base64 pepper (at least 32 bytes) for client-rule credential hashes. If set, it is used instead of the environment variable. A relative path resolves against the content root. | yes |
| `MaxConnections` | integer | `256` | Maximum number of open KMIP connections, 1 to 100000. | no |
| `IdleTimeoutSeconds` | integer | `120` | How long a connection may wait for its next request before the gateway closes it, 0 to 604800 (7 days). 0 turns the idle timeout off; `MaxConnections` still bounds the open connections. Clients that keep one connection open and do not reconnect before a request need a value above their longest pause, or 0. The MySQL KMIP keyring is such a client (see [clients.md](clients.md#percona-server-for-mysql)). | no |
| `RevocationMode` | string | `NoCheck` | Revocation check of client certificates: `NoCheck`, `Online` (fetches the CRLs or OCSP responses named in the certificates) or `Offline` (the operating system's cached CRLs only). With `Online` or `Offline`, a certificate whose status cannot be determined is refused. | yes (new connections) |

Client certificates are validated against `TrustedClientCaPaths` only; the operating system's trust store is not used.
The certificate must allow client authentication (an extended key usage of `clientAuth`, or none). Certificate
downloads are off, except for revocation data with `RevocationMode` `Online`. A client certificate that expires
closes its connection at the next request.

Only the first certificate in `CertificatePath` is used, and there is no setting for intermediate certificates. Issue
the server certificate directly from a CA that the clients trust, or check that the clients can build the chain.

These limits are fixed and cannot be configured: at most 64 batch items per request, a 4 MiB response limit, 256 TLS
handshakes in progress (8 per source address, an IPv6 /64 network counting as one address), 5 seconds for the whole
ClientHello to arrive, a 10-second handshake timeout and a 30-second limit for reading one message. The 5 seconds
cover the ClientHello in all the TLS records the client splits it into. A ClientHello larger than 16 KiB, or split into
more than 32 KiB of records, is refused: the connection is closed at once and logged as a failed handshake (warning
3003). So is a connection whose first bytes are not a ClientHello in TLS handshake records (application data, an alert,
an SSL 2.0 hello or any other data), with the reason `data that is not a TLS ClientHello`.

Failed handshakes (warning 3003) and connections refused at a limit (warning 3007) are logged once per client address
and 10 seconds. The number left out follows as warning 3130 or 3131, with the next refusal of that address or, once the
10 seconds are over, with the next connection of any client. Beyond 100 addresses in 10 seconds, further addresses share
one warning, and their count shows `(many clients)` as the address. An address counted there gets a warning of its own
when it is refused again in a later 10 seconds: 10 more warnings per 10 seconds are kept for such addresses, so a flood
from many addresses cannot hide one client for good.

A quarter of the handshake slots (64) is reserved for known clients: source addresses (IPv6: /64 networks) from which
a client whose certificate matched a client rule connected in the last 24 hours and had a request processed. Connections from any other address
share the other 192 slots. Anyone who can reach the port can fill those, for example from 24 addresses with 8 silent
connections each, renewed every 5 seconds; clients that connected before keep connecting, but a client connecting for
the first time from a new address, or any client right after a restart of the gateway, is refused while the flood
lasts (event 3007, with the reason in event 3127 at `Trace`, and `keysgateway.tls.rejected` with `reason=limit`). The gateway remembers up to 4,096
addresses; only clients with a matching certificate that send a request add to the list. An address seen again an hour
or more after it was added is established (event 3136 at `Trace`): when the list is full, a new address replaces the
recent address used longest ago (event 3137 at `Debug`), never an established one, so a flood of new addresses cannot
push out the clients the gateway has served for a while. At most 3,072 addresses are established; beyond that, the one
used longest ago becomes recent again (event 3138 at `Trace`). A reload that changes
the client rules, the trusted client CAs or intermediates, or `RevocationMode` empties the list (event 3132 at `Debug`);
so does a reload that turns KMIP off. A reload that changes only other settings, the server certificate included, keeps
it. The reserve has limits: see [Security](security.md#accepted-risks). Allow port 5696 only from the database hosts.

A connection whose certificate matches no client rule takes no connection slot. It keeps its handshake slot (from an
unknown address, one of the 192) until it closes: it gets one denied response to one request, which must start within
the handshake timeout. The
request may then take up to the 30-second read limit and the response up to 30 seconds to write, so such a connection
can hold its slot for about 70 seconds.

Validation messages: "RevocationMode must be NoCheck, Online or Offline (got '...').", "Kmip:Port must be from 1 to
65535 (got ...).", "Kmip:MaxConnections must be from 1 to 100000 (got ...).", "Kmip:IdleTimeoutSeconds must be from 0 to 604800
(got ...).", "Kmip:Address: invalid address
'...'.", "Kmip: CertificatePath and CertificateKeyPath are required.", "Kmip: cannot load the certificate: ...",
"Kmip:TrustedClientCaPaths: cannot load '...'", "Kmip:TrustedClientCaPaths: at least one client CA is required (client
certificates are mandatory).", "Kmip: client-rule credentials need a base64 pepper of at least 32 bytes in '...'."

#### `Kmip:ClientRules`

A client rule maps a client certificate to a principal: a namespace and a set of permissions. Rules are checked in
order and the first rule whose criteria all match decides. A certificate that matches no rule gets one error response,
and then its connection is closed.

| Setting | Type | Default | Description |
|---|---|---|---|
| `Name` | string | empty | The principal name, used in logs, audit events and as the rate-limit bucket. Give each rule a unique name. |
| `Namespace` | string | empty | A configured namespace. Required. |
| `Permissions` | list of strings | `DatabaseClient` | Permission names (see below). An empty list means `DatabaseClient`. |
| `SubjectCommonName` | string | none | The subject CN must equal this value (case-sensitive). Only the CN attribute is compared; a subject with several CNs matches no CN rule. |
| `SanDns` | string | none | A DNS subject alternative name must equal this value (not case-sensitive). |
| `SanUri` | string | none | A URI subject alternative name must equal this value (case-sensitive). |
| `SanEmail` | string | none | An e-mail subject alternative name must equal this value (not case-sensitive). |
| `Issuer` | string | none | The issuer distinguished name must equal this string exactly, as .NET formats it. |
| `CertificateSha256` | string | none | SHA-256 fingerprint of the whole certificate, in hexadecimal. Colons, spaces and case are ignored. |
| `SpkiSha256` | string | none | SHA-256 fingerprint of the certificate's public key (SubjectPublicKeyInfo), in hexadecimal. Colons, spaces and case are ignored. |
| `CredentialUsername` | string | none | A user name the client must also send as a KMIP header credential, as a second factor on top of the certificate. For clients that always send one, such as the SecureBlackbox KMIP client. |
| `CredentialPasswordHash` | string | none | The password hash for `CredentialUsername`: 64 hexadecimal characters from `kmip-credential create`. |

Rules for client rules:

- Each rule needs at least one matching criterion (`SubjectCommonName`, `SanDns`, `SanUri`, `SanEmail`, `Issuer`,
  `CertificateSha256` or `SpkiSha256`). A criterion that is set must not be blank.
- `CredentialUsername` and `CredentialPasswordHash` go together: both or neither.
- To revoke one client at once, remove its rule, or pin it with `CertificateSha256` or `SpkiSha256`. Removing a CA
  only affects new connections.

Validation messages: "Kmip:ClientRules:<name>: unknown namespace '...'.", "unknown permission '...'.", "Client rule
'...' has no matching criteria.", "Client rule '...' has an empty matching criterion.", "Client rule '...' needs both
CredentialUsername and CredentialPasswordHash, or neither.", "The password hash must be 64 hexadecimal characters."

**Permissions** (used by `Kmip:ClientRules` and `Vault:Tokens`):

| Name | Grants |
|---|---|
| `Read` | read key material (KMIP Get, Vault read) |
| `ReadMetadata` | read metadata and attributes (KMIP Get Attributes, Vault metadata, Transit key information) |
| `Locate` | find objects (KMIP Locate, Vault and Transit list) |
| `Create` | create or register objects (KMIP Register and Create, Vault write, Transit key create; with Transit `encrypt` it also lets a missing key be created) |
| `ModifyAttributes` | modify attributes |
| `Lifecycle` | lifecycle changes other than Destroy (Activate, Revoke; Vault soft delete and undelete; Transit key rotate and config) |
| `Destroy` | destroy objects (also Vault destroy and Transit key delete); also needs `AllowDestroy` on the namespace |
| `Admin` | administrative operations |
| `Encrypt` | Transit `encrypt`, `datakey` and (with `Decrypt`) `rewrap` |
| `Decrypt` | Transit `decrypt` and (with `Encrypt`) `rewrap` |
| `TransitClient` | shorthand for `Encrypt`, `Decrypt` and `ReadMetadata`, the permissions of an application that encrypts and decrypts with Transit keys |
| `DatabaseClient` | shorthand for `Read`, `ReadMetadata`, `Locate` and `Create`, the permissions of a database client such as pg_tde |

### `Vault`

The HashiCorp-Vault-compatible KV v2 API, served by Kestrel. With `https`, it accepts TLS 1.2 and 1.3 and HTTP/1.1 and
HTTP/2.

| Setting | Type | Default | Description | Reload |
|---|---|---|---|---|
| `Enabled` | boolean | `true` | Whether the Vault API runs. | no |
| `Url` | string | `https://0.0.0.0:8200` | Listen URL. The host must be an IP address, `localhost`, `0.0.0.0` or `[::]`. Production mode requires `https`. | no |
| `CertificatePath` | string | none | TLS certificate, PEM. Required with `https`. | yes |
| `CertificateKeyPath` | string | none | TLS private key, PEM, not encrypted. Required with `https`. | yes |
| `TokenPepperEnvironmentVariable` | string | `KEYSGATEWAY_TOKEN_PEPPER` | Environment variable with the base64 token pepper, at least 32 bytes. Required in both modes unless `TokenPepperFile` is set. | no |
| `TokenPepperFile` | string | none | File with the base64 token pepper, at least 32 bytes. If set, it is used and the environment variable is ignored (a start-up warning is logged if the variable is set too). A relative path resolves against the content root. | no |
| `MaxConnections` | integer | `1024` | Maximum number of open connections to the Vault URL (the Vault API, and the health endpoints when they are served there), 1 to 100000. A connection beyond it is closed at once, before its TLS handshake; it does not wait. The request headers must arrive within 10 seconds, and an idle keep-alive connection is closed after 30 seconds. | no |
| `MaxConnectionsPerAddress` | integer | `64` | How many of `MaxConnections` one client address may hold, 1 to 100000; an IPv6 address counts by its /64 network. Further connections from that address are closed at once, so that one host cannot lock out the other clients. Raise it for many clients behind one NAT address. | no |
| `MaxConcurrentRequestsPerToken` | integer | `32` | How many requests of one token may be in progress at once, 1 to 10000. A further request of that token gets 429 with `Retry-After: 1` until one finishes. | no |
| `Mounts` | list | empty | KV v2 and Transit mounts. See [`Vault:Mounts`](#vaultmounts). | no |
| `Tokens` | list | empty | Tokens. See [`Vault:Tokens`](#vaulttokens). | yes |

The health endpoints are also served on this URL when `Health:Enabled` is `true`. They then share its connection
limits; set `Health:Url` to give the probes a listener of their own that a flood of the Vault port does not reach.

Refused connections are logged as warning 4126 once per client address, reason and 10 seconds; the number refused in
the meantime follows as warning 4127. Beyond 100 addresses in 10 seconds, further addresses share one warning, and their
count shows `(many clients)` as the address. An address counted there gets a warning of its own when it is refused again
in a later 10 seconds (up to 10 such addresses per 10 seconds).

Validation messages: "Vault:Url: invalid URL '...'.", "Vault:Url: plain HTTP is refused in Production mode; use
https.", "Vault: Url must use an IP address, localhost, 0.0.0.0 or [::] as its host.", "Vault: CertificatePath and
CertificateKeyPath are required.", "Vault: cannot load the certificate: ...", "Vault: the token pepper environment
variable '...' is not set.", "Vault: the token pepper must be at least 32 bytes.", "Vault: the token pepper is not
valid base64.", "Vault:MaxConnections must be from 1 to 100000 (got ...).", "Vault:MaxConnectionsPerAddress must be
from 1 to 100000 (got ...).", "Vault:MaxConcurrentRequestsPerToken must be from 1 to 10000 (got ...)."

#### `Vault:Mounts`

| Setting | Type | Default | Description |
|---|---|---|---|
| `Path` | string | empty | The mount path, for example `tde`. Leading and trailing `/` are removed. |
| `Namespace` | string | empty | A configured namespace. Required. |
| `Type` | string | `Kv` | `Kv` (KV v2) or `Transit`. A Transit mount is listed by `sys/mounts` with the type `transit`. |
| `Description` | string | empty | Free text that `sys/mounts` reports for the mount. |
| `WritePolicy` | string | `WriteOnce` | `WriteOnce`: a path can be written once; a write to a path whose latest version exists and is not destroyed fails with Vault's check-and-set error, also after a soft delete. Suited to database keys, which must never change. `Versioned`: standard KV v2 versioning. |
| `MaxVersions` | integer | `0` | Maximum versions kept per path; 0 means 10. A per-secret `max_versions` set through the API takes precedence. |
| `CasRequired` | boolean | `false` | Whether every write must carry the check-and-set parameter. |

`WritePolicy`, `MaxVersions` and `CasRequired` belong to KV mounts; setting one on a `Transit` mount is a configuration
error. No two mounts can have the same path, whatever their types and namespaces. A token's `Mounts` list may name
mounts of either type; an empty list covers every KV mount of the token's namespace and no Transit mount. A token
reaches a Transit mount only when its list names it, so that a token made for KV cannot create or rotate Transit keys.

Mounts resolve by longest prefix, so a client can name a deeper mount path, such as the `tde/data/global-key` form in
the pg_tde documentation, and still reach the `tde` mount. For the same reason a mount may not lie inside another:
with `tde` and `tde/data` both configured, a request for `tde/data/...` could reach either.

Validation messages: "Vault:Mounts:<path>: invalid mount path." (empty, starting with `sys` or `auth`, or containing an
empty, `.` or `..` segment), "unknown namespace '...'.", "unknown write policy '...'.", "unknown mount type '...'; use Kv or Transit.",
"Vault:Mounts:<path>:<setting>: ... is a setting of KV mounts and must not be set on a Transit mount.", "the mount lies
inside the mount '...', so requests for its paths could reach either. Mount paths must not contain one another." Mount
paths must be unique across all namespaces, whatever the mount types. Mounts need a restart, so in a reload these
problems are reported as event 6031, and they stop the next start.

Reload: no.

#### `Vault:Tokens`

| Setting | Type | Default | Description |
|---|---|---|---|
| `Name` | string | empty | The principal name, used in logs, audit events and as the rate-limit bucket. Give each token a unique name. |
| `TokenHash` | string | empty | The keyed hash of the token: 64 hexadecimal characters from `token create`. |
| `Namespace` | string | empty | A configured namespace. Required. |
| `Permissions` | list of strings | `DatabaseClient` | Permission names (see the [permissions table](#kmipclientrules)). An empty list means `DatabaseClient`. |
| `Mounts` | list of strings | empty | Mount paths the token may use. Empty means every KV mount of its namespace and no Transit mount; a Transit mount must be named. Name the mounts in each token. |

Clients send the token as `X-Vault-Token` or `Authorization: Bearer`. The token itself never appears in the
configuration or the logs.

Validation messages: "Vault:Tokens:<name>: unknown namespace '...'.", "TokenHash must be 64 hexadecimal characters
(see 'token create').", "unknown permission '...'.", "Mounts names '...', which is not a configured mount.",
"Mounts names '...', a mount of the namespace '...'; the token belongs to '...' and could never use it."

Reload: yes.

### `RateLimit`

A token bucket per principal, on both protocols. Each KMIP client rule and each Vault token has its own bucket;
unauthenticated requests share buckets by remote address (an IPv6 address by its /64 network), and all unauthenticated
requests of a protocol together also share one bucket with four times `PermitsPerSecond` and `Burst`, so that a client
with many addresses cannot multiply its allowance. A rejected KMIP request gets General Failure for every batch
item; a rejected Vault request gets HTTP 429 with `Retry-After: 1`. Health probes are not limited.

| Setting | Type | Default | Description |
|---|---|---|---|
| `PermitsPerSecond` | integer | `50` | Sustained requests per second per principal. 0 turns the limit off. |
| `Burst` | integer | `100` | Requests that may arrive at once. At least `PermitsPerSecond`. |

A KMIP batch takes one permit per item. Validation: "RateLimit: PermitsPerSecond must be 0 (off) or more, and Burst at
least PermitsPerSecond."

Reload: no.

### `Health`

The endpoints `/health/live` and `/health/ready`. They return statuses only: no secrets, no names of keys, vaults or
paths.

| Setting | Type | Default | Description |
|---|---|---|---|
| `Enabled` | boolean | `true` | Whether the health endpoints are served. |
| `Url` | string | none | An extra plain-HTTP endpoint for the health probes only, for example `http://0.0.0.0:8201`. The host must be an IP address, `localhost`, `0.0.0.0` or `[::]`, and the port must be given, must not be 0 and must differ from the Vault port. This endpoint answers 404 for every path outside `/health`. It has connection limits of its own (256 connections, 16 per client address), so a flood of the Vault port does not reach the probes. Bind it to a network that only the orchestrator reaches. |
| `Interval` | time span | `00:00:30` | How often the readiness checks run. 5 seconds to 1 hour. Each run unwraps every namespace's root key once, which is one KEK call per namespace. |

Where the endpoints are served:

- on the Vault endpoint, if the Vault API is enabled;
- on `Url`, if it is set;
- nowhere, if the Vault API is disabled and `Url` is not set. The server then logs a warning and opens no HTTP port
  at all (KMIP only).

The readiness checks run every `Interval` whether or not the endpoints are served, also with `Enabled` set to `false`.
Besides reporting, they keep the key protectors safe: an Azure RSA KEK found unusable stops new wraps, and a rotated
Azure KEK is picked up (see [Limitations](limitations.md)).

`/health/live` answers 200 while the process serves requests. `/health/ready` serves the result of the last check run:
200 if every check is healthy, 503 otherwise, and 503 until the first run has finished. The checks are: each
namespace's metadata store answers and its root key unwraps (a namespace without a root key yet counts as healthy),
and each material store and protector is reachable. A protector or store that is Unsafe but reachable still counts as
healthy here; the details go to the log when a check changes state. See [Operations](operations.md).

Validation messages: "Health: Interval must be from 5 seconds to 1 hour.", "Health: Url must be an http:// URL with an
IP address, localhost, 0.0.0.0 or [::] (the probe endpoint carries no secrets).", "Health: Url must name a port other
than 0.", "Health: Url must use a different port from the Vault API." The interval is validated even if `Enabled` is
`false`.

Reload: no.

### `Cache`

| Setting | Type | Default | Description |
|---|---|---|---|
| `PlaintextTtl` | time span | `00:00:00` | How long decrypted material stays in memory: 0 (off) to 5 minutes. It absorbs bursts and short KEK outages, at the cost of plaintext keys held in process memory for that long. |
| `TransitKeyTtl` | time span | `00:15:00` | How long an unwrapped Transit key version stays in memory: 0 (off) to 24 hours. The cache holds unwrapped key material in process memory. The key document is still read fresh for every request, so a rotation or a raised `min_decryption_version` applies at once, also with a warm cache. |
| `TransitKeyCapacity` | integer | `10000` | The most unwrapped Transit key versions held in memory: 0 (off) to 1,000,000. When the cache is full, expired entries go first, then the oldest. |

When the plaintext cache is on, the server logs a warning at start-up; the Transit key cache logs no such warning, although it also
holds key material in memory. Metadata is still read fresh for every request, and Destroy evicts the object at once on
the instance that destroyed it (for Transit, the destroyed key version). Expired plaintext cache entries are zeroed by a
sweep that runs every quarter of `PlaintextTtl` (at least every 250 milliseconds), whether or not they are read again,
so decrypted material stays in memory for at most 1.25 × `PlaintextTtl` (`PlaintextTtl` plus 250 milliseconds below one
second). The cache holds at most 10,000 entries and 64 MiB; values larger than 64 KiB (big KV secrets) are not cached.
Validation: "Cache: PlaintextTtl must be from 0 (off) to 5 minutes." The Transit settings are validated the same way:
"Cache: TransitKeyTtl must be from 0 (off) to 24 hours." and "Cache: TransitKeyCapacity must be from 0 (off) to
1,000,000."

Expired Transit key cache entries are zeroed the same way: a sweep runs every quarter of `TransitKeyTtl` (at least
every 250 milliseconds), whether or not the entries are read again. An unwrapped key version therefore stays in memory
for at most 1.25 × `TransitKeyTtl` (about 19 minutes with the default of 15 minutes), also after its key was deleted on
another instance or when it is no longer used. The cache holds at most `TransitKeyCapacity` entries.

The ciphertext cache of each material store is set separately with `Backends:<name>:Store:CacheCapacity`.

Reload: no.

### `Localization`

| Setting | Type | Default | Description |
|---|---|---|---|
| `Culture` | string | empty | The language of logs, errors, health problems, configuration errors and command output, for example `de` or `de-AT`. Empty means English. |
| `LocalizeProtocolMessages` | bool | `false` | Also translate the descriptive texts sent to clients (KMIP Result Messages, the gateway's own Vault error descriptions). Off: clients receive English. |

Protocol strings that clients match on, codes, event IDs and configuration paths are never translated. An invalid culture,
or one without a translation, is logged as a warning (event 5301) and the messages stay in English. The `admin`,
`token`, `pepper` and `kmip-credential` commands read the same setting. See [Localization](localization.md).

Reload: no.

### `License`

| Setting | Type | Default | Description |
|---|---|---|---|
| `KeyFile` | string | empty | The file that holds the license key. Empty means `license.key` in the content root, next to `appsettings.json`. A relative path is resolved against the content root, like other path settings; an absolute path is used as it is. |

The server reads this file at start-up and checks the key (see [License keys](installation.md#license-keys)). The file
holds the text of the key as you received it: on one line, in groups or wrapped, in UTF-8 (with or without a byte order
mark) or UTF-16 with a byte order mark; case, spaces, hyphens and line breaks do not matter. A file of more than 32,768
characters is refused as too large without being read in full.

**The server only reports the license; it enforces nothing.** It logs at start-up, and again after every change of the
configuration and of the key file, which license it runs under (events 7300 to 7305, see
[Operations](operations.md#logs-and-event-ids)), or that there is no key file. A missing, unreadable or refused key
never stops the server, refuses a request or limits a function, and the server counts no seats.

The setting is for deployments without the installers: a container with a secret mounted outside the configuration
directory, Kubernetes, an XCOPY folder. The Windows installer and `install.sh` manage `license.key` in the
configuration folder and ignore this setting, so an installed service keeps its key under that name. The key text is
never a setting: put it in the file, not in the configuration, an environment variable or the command line. Restrict
who can read the file (the `license.key` that `install.sh` makes is `root:keysgateway`, mode 0640).

Check the file without starting the server: [`license check`](cli.md#license-check).

Reload: yes. After a change of the configuration the key is checked again, with the new path; a change of the key file
itself is noticed within 30 seconds.

### `Logging`

The standard .NET logging section. With no `Logging` section, the default level is `Information` and logs go to the
console. Under systemd the console output is formatted for the journal. On Windows, warnings and errors also go to the
Windows Event Log (see [`Logging:EventLog`](#loggingeventlog)). Two more outputs are optional:
a rolling log file ([`Logging:File`](#loggingfile)) and syslog ([`Logging:Syslog`](#loggingsyslog)).

A Windows service has no console. Its Information events, the audit trail included, therefore reach only the log
file, and syslog if that is configured. Turn on the log file for a service.

| Category | Contents |
|---|---|
| `KeysGateway.Audit` | One audit event (event 9001, level Information) per KMIP batch item and per Vault request: protocol, principal, remote address, namespace, operation, target, outcome. Never material, tokens or credentials. |
| `KeysGateway.*` | Gateway events: start-up warnings, root-key messages, reload results, readiness changes, reconciler and backup results. |
| `Microsoft.AspNetCore` | Kestrel and the HTTP pipeline. |

Example: keep the gateway at `Information`, quiet down ASP.NET Core, and write JSON lines:

```json
{
  "Logging": {
    "LogLevel": {
      "Default": "Information",
      "Microsoft.AspNetCore": "Warning",
      "KeysGateway.Audit": "Information"
    },
    "Console": { "FormatterName": "json" }
  }
}
```

Do not set `KeysGateway.Audit` above `Information` if you need the audit trail. The event IDs are listed in
[Operations](operations.md).

`Debug` adds what the gateway decided and why: which client rule or token matched, which namespace, backend and key
were used, cache hits and misses, why a request was refused, each backend call with its outcome and duration, and the
effective configuration at start-up. `Trace` adds internal detail for developers: KMIP message structure, request
routing, SQL operations by name, retries and state changes. Neither level ever logs key material, secret values,
tokens, passwords, peppers or credentials. Both are verbose, so turn them on for the categories you are looking at,
for example `"KeysGateway.Kmip": "Debug"`. See [Operations](operations.md#log-levels) for what each level contains.

#### `Logging:File`

Writes the log to a file that is rolled over at a size limit. It is off until `Path` is set. The gateway's own code
writes the file; no logging library is involved.

| Setting | Default | Meaning |
|---|---|---|
| `Path` | — | The log file, for example `logs/keysgateway.log`. A relative path is resolved against the content root, the directory the `appsettings` files are read from. Empty means no log file. |
| `RollSizeBytes` | `10485760` (10 MiB) | When the next message would make the file larger than this, the file is rolled over (65536 to 2147483647). |
| `RetainedFiles` | `10` | How many rolled-over files are kept (0–1000). `keysgateway.1.log` is the newest, and the oldest is deleted. With `0`, the file is deleted when it is full. |
| `FormatterName` | `text` | `text`: one line per message, `<UTC time> <level> <category>[<event ID>] <message>`. Further lines of a message or exception are indented by four spaces, so no logged text can pass for a new event. `json`: one JSON object per line, with `time`, `level`, `category`, `eventId`, `eventName`, `message` and `exception`. |
| `QueueCapacity` | `10000` | How many messages may wait to be written (1–1,000,000). When the queue is full, the oldest are dropped and counted. |
| `LogLevel` | `Logging:LogLevel` | The standard per-provider filters: the minimum level per category for the file only. |

The file gets the same messages as the other outputs. No level writes key material, secret values, tokens, passwords
or credentials, so the audit trail (`KeysGateway.Audit`, event 9001) is safe to keep in it.

The gateway creates a missing directory. On Linux and macOS, the directory it creates is readable by the service
account only (0700), and so is the file (0600). An existing file is restricted to 0600 when it is opened. On Windows
the directory and files inherit the ACL of the parent directory. Other programs can read the file while it is
written.

Logging never waits for the disk. If the file cannot be written (a full disk, missing permission), the gateway keeps
running. It reports the failure once: on standard error, and as event 5305 through the other outputs (Event Log,
journal, syslog). Messages are lost until the file can be written again, which is retried every 5 seconds. Then the
number lost is written into the file, and event 5306 is logged. On Windows, a program that holds the file open without
delete sharing can prevent the roll-over (event 5307). Writing then goes on in the current file, and the roll-over is
retried every 5 seconds. When the server stops, queued messages are written for up to 3 seconds. An invalid
`Logging:File` setting stops the start-up with a configuration error, and so does a `Path` that is, or whose
rolled-over files (`keysgateway.1.log`, `keysgateway.2.log` and so on, in the same folder) would be, a file the gateway
keeps: a database or its `-wal`, `-shm` or `-journal` file, a file in a backup folder, a pepper file, a certificate,
private key or CA file, an `appsettings*.json` file or another configuration file. The `admin` commands never write
this file; it is the running gateway's (see [Logs](operations.md#logs-and-event-ids)).

Example: a service on Windows that keeps everything from `Information` in the file, and warnings in the Event Log:

```json
{
  "Logging": {
    "LogLevel": { "Default": "Information", "Microsoft.AspNetCore": "Warning" },
    "File": {
      "Path": "C:\\ProgramData\\KeysGateway\\logs\\keysgateway.log",
      "RetainedFiles": 20
    }
  }
}
```

#### `Logging:EventLog`

On Windows, .NET writes the log to the Application log of the Windows Event Log.

| Setting | Default | Meaning |
|---|---|---|
| `SourceName` | `KeysGateway` | The event source. |
| `LogLevel` | `Warning` | The standard per-provider filters. Only warnings and errors are written unless you set, for example, `"LogLevel": { "Default": "Information" }`. |

A source must be registered before anything can be written under it, and registering it needs an administrator. The
service account cannot do it. The Windows installer registers `KeysGateway`. For an XCOPY installation, or a different
`SourceName`, register it once from an elevated PowerShell:

```powershell
[System.Diagnostics.EventLog]::CreateEventSource('KeysGateway', 'Application')
```

Until the source is registered, nothing reaches the Event Log; the gateway runs on.

#### `Logging:Syslog`

Sends the log to a syslog server, or to the local syslog daemon, in addition to the console. It is off by default.
The gateway's own code sends the messages; no syslog library or agent is involved.

| Setting | Default | Meaning |
|---|---|---|
| `Enabled` | `false` | Turns the syslog output on. |
| `Transport` | `Udp` | `Udp` (RFC 5426), `Tcp` (RFC 6587, octet-counting framing), `Tls` (RFC 5425), or `Local` (the local socket, Linux and other Unix systems only). |
| `Host` | — | The syslog server: a host name or IP address. Required for `Udp`, `Tcp` and `Tls`. |
| `Port` | `514`; `6514` for `Tls` | The server port. |
| `LocalSocketPath` | `/dev/log` | The local syslog socket (`Local`). |
| `Facility` | `daemon` | `kern`, `user`, `mail`, `daemon`, `auth`, `syslog`, `lpr`, `news`, `uucp`, `cron`, `authpriv`, `ftp`, `ntp`, `audit`, `alert`, `clock`, `local0` … `local7`. |
| `AppName` | `keysgateway` | The APP-NAME field. |
| `Hostname` | the machine name | The HOSTNAME field. |
| `EnterpriseNumber` | — | Your IANA private enterprise number. When it is set, each message carries the structured data `[keysgateway@<number> category="…" event="…"]`. Without it, the category starts the message text. |
| `MaxMessageSize` | `2048` | The largest message in bytes, header included (480–65000). Longer messages are cut at a character boundary. Check what your server accepts before you raise it for `Udp`. |
| `QueueCapacity` | `10000` | How many messages wait while the server is slow or unreachable (1–1,000,000). When the queue is full, the oldest message is dropped. The number dropped is sent as a warning once the server is reachable again. |
| `CaFile` | — | `Tls`: a PEM file of the CA certificates that the server certificate must chain to. Without it, the system trust store is used. |
| `ServerName` | `Host` | `Tls`: the name the server certificate must carry. |
| `ClientCertificatePath`, `ClientCertificateKeyPath` | — | `Tls`: a PEM client certificate and its private key, for servers that require mutual TLS. Set both or neither. |
| `CheckCertificateRevocation` | `false` | `Tls`: also check online that the server certificate is not revoked. Its certificate must then name a reachable CRL or OCSP responder. |
| `LogLevel` | `Logging:LogLevel` | The standard per-provider filters: the minimum level per category for syslog only. |

Messages use the RFC 5424 format. The event ID is the MSGID, and severities map from the log levels as follows:
Critical → 2 (crit), Error → 3 (err), Warning → 4 (warning), Information → 6 (info), Debug and Trace → 7 (debug).
`Local` uses the traditional local format, `<PRI>Mmm dd hh:mm:ss APP[PID]: MSG`, because every local daemon reads it,
journald included. On a systemd host the console output already goes to the journal, so `Local` matters mainly where
journald forwards to a separate syslog daemon or isn't used.

The TLS server certificate is always validated: it must chain to a trusted CA and carry the expected name. There is no
setting to turn that off. TLS 1.2 and 1.3 are used.

Logging never waits for the network. If sending fails, the gateway writes one line to standard error, keeps the
messages queued, and retries every 1 to 30 seconds. When sending works again, it writes another line. When the server
stops, queued messages are sent for up to 3 seconds. UDP delivery is not confirmed: use `Tcp` or `Tls` when lost
messages matter. An invalid `Logging:Syslog` setting stops the start-up with a configuration error.

Example: debug-level syslog over TLS to a central server, with the console unchanged:

```json
{
  "Logging": {
    "LogLevel": { "Default": "Information", "Microsoft.AspNetCore": "Warning" },
    "Syslog": {
      "Enabled": true,
      "Transport": "Tls",
      "Host": "<syslog-server>",
      "CaFile": "<config-dir>/syslog-ca.pem",
      "Facility": "local4",
      "LogLevel": { "Default": "Warning", "KeysGateway": "Debug", "KeysGateway.Audit": "Information" }
    }
  }
}
```

Reload: the `LogLevel` filters of every output follow the standard .NET behaviour and apply when the configuration
file changes. The other `Logging:Syslog`, `Logging:File` and `Logging:EventLog` settings take effect at the next start.

## Complete examples

All values in angle brackets are placeholders. Replace them, and keep the files readable only by the account that
runs the server.

### Development with SQLite

A single host with local SQLite stores and the development protector. This is for development and tests only: the
`Development` protector is refused in Production mode.

```jsonc
{
  "Logging": { "LogLevel": { "Default": "Information", "Microsoft.AspNetCore": "Warning" } },
  "KeysGateway": {
    "Mode": "Development",
    "MetadataStores": {
      "primary": { "Type": "Sqlite", "Path": "<data-dir>/meta.db" }
    },
    "Backends": {
      "local": {
        "Store": {
          "Type": "SqliteMaterial",
          "Path": "<data-dir>/material.db",
          "AcknowledgeSingleCopy": true,
          "BackupDirectory": "<data-dir>/backups"
        },
        // Without this variable the key is random per process, and nothing survives a restart.
        "Protector": { "Type": "Development", "DevelopmentKeyEnvironmentVariable": "<DEV_KEY_VARIABLE>" }
      }
    },
    "Namespaces": {
      "pg-a": { "Backend": "local", "MetadataStore": "primary" }
    },
    "Kmip": {
      "Address": "0.0.0.0",
      "Port": 5696,
      "CertificatePath": "<path-to-server-certificate.pem>",
      "CertificateKeyPath": "<path-to-server-key.pem>",
      "TrustedClientCaPaths": [ "<path-to-client-ca.pem>" ],
      "ClientRules": [
        { "Name": "pg-tde-1", "Namespace": "pg-a", "SubjectCommonName": "<client-certificate-cn>" }
      ]
    },
    "Vault": {
      "Url": "https://0.0.0.0:8200",
      "CertificatePath": "<path-to-server-certificate.pem>",
      "CertificateKeyPath": "<path-to-server-key.pem>",
      "Mounts": [ { "Path": "tde", "Namespace": "pg-a", "WritePolicy": "WriteOnce" } ],
      "Tokens": [ { "Name": "pg-tde-1", "Namespace": "pg-a", "TokenHash": "<64-hex-characters-from-token-create>" } ]
    },
    "Health": { "Enabled": true, "Url": "http://0.0.0.0:8201" }
  }
}
```

Environment: `KEYSGATEWAY_TOKEN_PEPPER` (from `pepper create`) and `<DEV_KEY_VARIABLE>` (32 random bytes in base64).
For a throw-away setup, `InMemory` stores and a `Development` protector without a key variable also work; then
nothing survives a restart.

### AWS

Material in Secrets Manager, data keys wrapped by a KMS key, metadata in SQLite. The AWS backends have been tested
against real KMS and Secrets Manager.

```jsonc
{
  "KeysGateway": {
    "Mode": "Production",
    "MetadataStores": {
      "primary": { "Type": "Sqlite", "Path": "/var/lib/keysgateway/meta.db" }
    },
    "Backends": {
      "aws": {
        "Store": { "Type": "AwsSecretsManager", "Region": "<region>", "Prefix": "keysgateway" },
        "Protector": { "Type": "AwsKms", "Region": "<region>", "KeyId": "<key-arn>" }
      }
    },
    "Namespaces": {
      "pg-a": {
        "Backend": "aws",
        "MetadataStore": "primary",
        // Set after the first start; see "RootKeyCheck".
        "RootKeyCheck": null
      }
    },
    "Kmip": {
      "Address": "::",
      "Port": 5696,
      "CertificatePath": "/etc/keysgateway/kmip-server.pem",
      "CertificateKeyPath": "/etc/keysgateway/kmip-server.key",
      "TrustedClientCaPaths": [ "/etc/keysgateway/client-ca.pem" ],
      "ClientRules": [
        { "Name": "pg-cluster-1", "Namespace": "pg-a", "SubjectCommonName": "<client-certificate-cn>" }
      ]
    },
    "Vault": {
      "Url": "https://0.0.0.0:8200",
      "CertificatePath": "/etc/keysgateway/vault-server.pem",
      "CertificateKeyPath": "/etc/keysgateway/vault-server.key",
      "Mounts": [ { "Path": "tde", "Namespace": "pg-a", "WritePolicy": "WriteOnce" } ],
      "Tokens": [
        { "Name": "pg-cluster-1", "Namespace": "pg-a", "TokenHash": "<64-hex-characters-from-token-create>", "Mounts": [ "tde" ] }
      ]
    },
    "Health": { "Url": "http://0.0.0.0:8201" }
  }
}
```

Environment: `KEYSGATEWAY_TOKEN_PEPPER`, plus AWS credentials from the default chain (preferably a role: instance
profile, ECS task role or IRSA). The IAM permissions are listed in [Deployment](deployment.md#aws).

To keep the material locally and use KMS only as the KEK, replace the store with `SqliteMaterial`:

```jsonc
"Store": {
  "Type": "SqliteMaterial",
  "Path": "/var/lib/keysgateway/material.db",
  "AcknowledgeSingleCopy": true,
  "BackupDirectory": "/var/lib/keysgateway/backups"
}
```

Copy the backups off the host. The database is the only copy of the keys.

### Azure

Material in Key Vault secrets, data keys wrapped by a Key Vault key, metadata in SQLite, authentication with a managed
identity. The Azure backends have been tested against real Key Vault.

```jsonc
{
  "KeysGateway": {
    "Mode": "Production",
    "MetadataStores": {
      "primary": { "Type": "Sqlite", "Path": "/var/lib/keysgateway/meta.db" }
    },
    "Backends": {
      "azure": {
        "Store": { "Type": "AzureKeyVaultSecrets", "VaultUri": "https://<vault-name>.vault.azure.net/", "Prefix": "kg" },
        // A256KW needs an oct-HSM key; use "RSA-OAEP-256" with an RSA key instead.
        "Protector": {
          "Type": "AzureKeyVaultKey",
          "KeyId": "https://<kek-vault-name>.vault.azure.net/keys/<kek-name>/<kek-version>",
          "Algorithm": "A256KW"
        },
        // Empty ClientId: the system-assigned identity. Set it for a user-assigned identity.
        "AzureCredential": { "Kind": "ManagedIdentity", "ClientId": "<managed-identity-client-id>" }
      }
    },
    "Namespaces": {
      "pg-a": { "Backend": "azure", "MetadataStore": "primary", "RootKeyCheck": null }
    },
    "Kmip": {
      "Address": "::",
      "Port": 5696,
      "CertificatePath": "/etc/keysgateway/kmip-server.pem",
      "CertificateKeyPath": "/etc/keysgateway/kmip-server.key",
      "TrustedClientCaPaths": [ "/etc/keysgateway/client-ca.pem" ],
      "ClientRules": [
        { "Name": "pg-cluster-1", "Namespace": "pg-a", "SubjectCommonName": "<client-certificate-cn>" }
      ]
    },
    "Vault": {
      "Url": "https://0.0.0.0:8200",
      "CertificatePath": "/etc/keysgateway/vault-server.pem",
      "CertificateKeyPath": "/etc/keysgateway/vault-server.key",
      "Mounts": [ { "Path": "tde", "Namespace": "pg-a", "WritePolicy": "WriteOnce" } ],
      "Tokens": [
        { "Name": "pg-cluster-1", "Namespace": "pg-a", "TokenHash": "<64-hex-characters-from-token-create>", "Mounts": [ "tde" ] }
      ]
    },
    "Health": { "Url": "http://0.0.0.0:8201" }
  }
}
```

Environment: `KEYSGATEWAY_TOKEN_PEPPER`. The vault requirements (purge protection, key type) and the roles are listed
in [Deployment](deployment.md#azure).

For a service principal with a certificate instead of a managed identity:

```jsonc
"AzureCredential": {
  "Kind": "ClientCertificate",
  "TenantId": "<tenant-id>",
  "ClientId": "<application-client-id>",
  "CertificatePath": "/etc/keysgateway/azure-client.pem"
}
```
