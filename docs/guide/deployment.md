# Deployment

This page explains how to prepare, install and start KeysGateway: with an installer, as a Windows service, under
systemd, or as a container. Every setting mentioned here is described in the [Configuration reference](configuration.md).
The commands are described in the [Command-line reference](cli.md).

## Deployment methods

| Method | Platform | What you get | Read |
|---|---|---|---|
| Windows installer | Windows 10 1809 / Server 2019 or later, x64 and arm64 | the service, folders with restricted ACLs, a firewall rule, a starter configuration and a token pepper | [Installation](installation.md#windows-installer) |
| Linux packages and `install.sh` | Debian 12+, Ubuntu 22.04+, RHEL, AlmaLinux and Rocky 9+, x64 and arm64 (systemd 248 or later; `install.sh` checks it, the packages do not) | the `keysgateway.service` unit, the `keysgateway` user, directories, a starter configuration and a token pepper | [Installation](installation.md#linux-packages) |
| XCOPY package | Windows and Linux, x64 and arm64 | one self-contained folder; nothing is registered; run it from a console or make it a service yourself | [Installation](installation.md#xcopy-package) |
| Container image | any Linux container engine | a read-only image you configure by mounting files | [Container image](#container-image) |
| Manual | anywhere you can publish .NET | you build and place everything | the sections below |

The installers and packages are self-contained: the .NET runtime is included. The installers perform the manual steps
below for you (users, directories and permissions, the service, the pepper file, a starter configuration), but you
still prepare the cloud permissions and the certificates, and you add the client rules and tokens to the configuration
afterwards. The installers also ask for the license key of a purchased license; in the other methods you place it
yourself ([License key](#license-key)). To build them yourself, see [Building the packages](building.md).

## What you deploy

KeysGateway is one process, `KeysGateway.Server`. It serves:

| Endpoint | Default | Configured by |
|---|---|---|
| KMIP over TLS (mutual TLS) | TCP 5696 on all addresses | `Kmip:Address`, `Kmip:Port` |
| Vault-compatible KV v2 API over HTTPS | TCP 8200 on all IPv4 addresses | `Vault:Url` |
| Health probes over plain HTTP (optional) | not served; the examples use 8201 | `Health:Url` |

`/health/live` and `/health/ready` are also served on the Vault endpoint. Open only the ports your clients need. Bind
the plain-HTTP health endpoint to a network that only your orchestrator or monitoring reaches.

The server needs:

- a configuration directory with `appsettings.json` and the TLS certificates (read-only for the server);
- a writable data directory for the SQLite databases and their backups, on a local disk;
- a few secrets in environment variables: the token pepper, and for development the development key;
- for cloud backends, a cloud identity with the permissions listed below.

## Prerequisites

| For | You need |
|---|---|
| Building | The .NET 10 SDK (see `global.json`). |
| Running from a release package (installer, `.deb`, `.rpm`, XCOPY) | Nothing: the runtime is included. |
| Running from a framework-dependent publish | The ASP.NET Core 10 runtime on Windows or Linux. |
| Running the container | A Linux container engine. The image is built from `mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled`. |
| Certificates | A CA for client certificates, server certificates for the KMIP and Vault endpoints. See [TLS certificates](#tls-certificates). |
| AWS backend | A symmetric KMS key, Secrets Manager in the same account, and an IAM role. See [AWS](#aws). |
| Azure backend | A Key Vault with purge protection for the KEK, a vault for the secrets, and a managed identity, workload identity or service principal with a certificate. See [Azure](#azure). |

On Windows, the operating system controls the TLS cipher suites. The gateway checks the negotiated suite after the
handshake and drops connections that use a suite outside its policy. See [Security](security.md).

## Choose a metadata store and a backend

Each namespace uses one metadata store and one backend (a material store plus a key protector). See
[Concepts](concepts.md) for what each one holds.

**Metadata store.** Use `Sqlite` on a local disk. Network file systems (NFS, SMB) are refused where they can be
detected, because SQLite locking is unreliable on them. `InMemory` is for development only.

**Backend.**

| Backend | Material store | Key protector (KEK) | Mode | Notes |
|---|---|---|---|---|
| AWS | `AwsSecretsManager` | `AwsKms` | Production | Material is durable and replicated by AWS. Tested against real KMS and Secrets Manager. |
| Azure | `AzureKeyVaultSecrets` | `AzureKeyVaultKey` | Production | Material is durable and replicated by Azure. Tested against real Key Vault. |
| Local material, cloud KEK | `SqliteMaterial` | `AwsKms` or `AzureKeyVaultKey` | Production | The local database is the only copy of every key. Needs `AcknowledgeSingleCopy` and a `BackupDirectory`. Copy the backups off the host. |
| Local development | `SqliteMaterial` or `InMemory` | `Development` | Development only | The development protector is refused in Production mode. |

There is no Production setup without a cloud key protector.

## Cloud prerequisites

The permissions below were checked against live AWS and Azure accounts: pg_tde ran end to end (72 of 72 checks) with a
gateway that had only these permissions. pg_tde does not use the destroy and purge paths. The backend test suites
checked those paths live, but with broader test identities: the same Secrets Manager actions plus `DescribeSecret` on
AWS, and Key Vault Secrets Officer on Azure. Check them in a test account of your own before you rely on them.

Changes to the KEK do not reach the gateway at once. Disabling or deleting the KEK (on AWS, scheduling its deletion)
stops unwraps after about a minute on AWS KMS, and after about 5 seconds on Azure Key Vault. See
[Limitations](limitations.md#live-cloud-services) for the measured times.

### AWS

**The KEK.** Create a KMS key with:

- key spec `SYMMETRIC_DEFAULT` and key usage `ENCRYPT_DECRYPT`;
- key state `Enabled`;
- no expiring imported key material.

The server checks these properties with `DescribeKey` at start-up and for readiness. In Production mode it refuses to
start if they are not met.

The gateway cannot read the key policy, so it cannot check this: in the key policy, deny `kms:ScheduleKeyDeletion` and
`kms:DisableKey` to the gateway's role, and ideally to everyone except a break-glass administrator. If the KEK is
deleted, every key it protects is lost.

**The IAM permissions.** These are all the AWS calls the backends make:

| Action | Resource | Used for |
|---|---|---|
| `kms:Encrypt` | the KEK | wrapping data keys and the namespace root key |
| `kms:Decrypt` | the KEK and every ARN in `AllowedKeyArns` | unwrapping |
| `kms:DescribeKey` | the KEK | resolving `KeyId` to its ARN for key pinning; start-up and readiness checks |
| `secretsmanager:CreateSecret` | the secrets under the prefix | storing a new material record (with tags) |
| `secretsmanager:GetSecretValue` | the secrets under the prefix | reading records; checking a retried create; marking a record destroyed or about to be purged |
| `secretsmanager:TagResource` | the secrets under the prefix | the tags set at creation; the `kg:destroyed` tag |
| `secretsmanager:UpdateSecretVersionStage` | the secrets under the prefix | the `KG_DESTROYED` staging label on destroyed records; the `KG_PURGED` label just before a purge |
| `secretsmanager:DeleteSecret` | the secrets under the prefix | the destroy policy; removing orphaned records of interrupted writes (force delete) |
| `secretsmanager:RestoreSecret` | the secrets under the prefix | cancelling a scheduled deletion |
| `secretsmanager:DescribeSecret` | the secrets under the prefix | checking whether a record whose deletion or destroyed mark Secrets Manager refused is already scheduled for deletion |
| `secretsmanager:ListSecrets` | `*` | start-up and readiness checks; `admin check` and `admin rebuild-metadata`; the reconciler's leftover sweep (once after the start, then daily). Without it the sweep fails (event 5006) and retries hourly; the other reconciler steps are not affected |

An IAM policy for one backend with the default prefix `keysgateway`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "KeysGatewayKek",
      "Effect": "Allow",
      "Action": [ "kms:Encrypt", "kms:Decrypt", "kms:DescribeKey" ],
      "Resource": "<key-arn>"
    },
    {
      "Sid": "KeysGatewayMaterial",
      "Effect": "Allow",
      "Action": [
        "secretsmanager:CreateSecret",
        "secretsmanager:GetSecretValue",
        "secretsmanager:TagResource",
        "secretsmanager:UpdateSecretVersionStage",
        "secretsmanager:DeleteSecret",
        "secretsmanager:RestoreSecret",
        "secretsmanager:DescribeSecret"
      ],
      "Resource": "arn:aws:secretsmanager:<region>:<account-id>:secret:keysgateway/*"
    },
    {
      "Sid": "KeysGatewayList",
      "Effect": "Allow",
      "Action": "secretsmanager:ListSecrets",
      "Resource": "*"
    }
  ]
}
```

Notes:

- The live test used this policy with two narrowings: the KMS statement matched the key by a resource tag
  (`aws:ResourceTag/<tag>` condition) instead of its ARN, and the secrets statement used the test's own prefix. Both
  work, if you prefer them.
- If the key policy does not delegate to IAM, grant the KMS actions to the role in the key policy itself.
- With `AllowedKeyArns` (for example the previous KEK during a migration), add `kms:Decrypt` on those keys.
- With `SqliteMaterial` as the store, only the KMS statement is needed.
- If `Store:KmsKeyId` names a customer managed key, Secrets Manager uses that key on the gateway's behalf. AWS
  documents that the caller then needs `kms:GenerateDataKey` and `kms:Decrypt` on it. This path has not been tested.
- The gateway sends the encryption context `kg:ns` (the namespace) and `kg:purpose` with every KMS call. It appears
  in CloudTrail.

**Credentials.** The backends use the AWS SDK default credential chain: environment variables, shared profile, web
identity (IRSA on EKS), ECS task role, or EC2 instance profile. There are no AWS key settings in the configuration.
Prefer a role over static keys.

### Azure

**The KEK vault and key.**

- Turn on purge protection on the vault that holds the KEK. Without it, the key could be destroyed for good, and the
  server refuses to start in Production mode.
- For `Algorithm` `A256KW` (recommended), create an `oct-HSM` key (Premium vault or Managed HSM). For `RSA-OAEP-256`,
  create an RSA key.
- The key must be enabled, within its validity dates, and permit both `wrapKey` and `unwrapKey`.

The server checks all of this at start-up and for readiness.

The live test used an RSA 3072 key with `RSA-OAEP-256`, and the key permitted only `wrapKey` and `unwrapKey`. That
is enough. `A256KW` with an `oct-HSM` key was not tested against a live vault. After a key rotation, if `KeyId` names
no version, the next readiness check (every `Health:Interval`, 30 seconds by default) moves new wraps to the new
version, and logs a warning (event 8160). Keys wrapped by older versions still unwrap. We recommend a versioned
`KeyId`, so that a principal who can create or import key versions cannot choose the key new data keys are wrapped
under (see [Configuration](configuration.md)). The readiness checks run whether or not the health endpoints are
served, so this also holds for a KMIP-only gateway. The same check refuses new wraps while the key is disabled or
deleted (see [Limitations](limitations.md#live-cloud-services)).

**The secrets vault.** Soft-delete retention is fixed when the vault is created (7 to 90 days). It decides how long a
deleted record stays recoverable. The secrets can live in the same vault as the KEK or in another one.

**Permissions.** These are the Key Vault operations the backends perform:

| Backend | Operations | Access policy permissions | Azure RBAC |
|---|---|---|---|
| `AzureKeyVaultKey` | get key (health check; public key for local RSA wrap), wrap key, unwrap key | keys: `get`, `wrapKey`, `unwrapKey` | built-in role Key Vault Crypto Service Encryption User (`keys/read`, `keys/wrap/action`, `keys/unwrap/action`) on the KEK vault or key |
| `AzureKeyVaultSecrets` | get secret, set secret, update secret properties (the destroyed tag), list secret properties (health check, `admin check`, rebuild, the reconciler's daily leftover sweep), delete secret, get and list deleted secrets, recover deleted secret, purge deleted secret | secrets: `get`, `list`, `set`, `delete`, `recover`, `purge` | built-in role Key Vault Secrets Officer on the secrets vault |

The gateway purges records in two cases: orphaned records left by interrupted writes, and the `Purge` destroy mode. If
the identity lacks the purge permission, or the vault has purge protection, these records stay soft-deleted until the
retention period ends.

**Narrower roles (tested).** The live test gave the gateway these narrower assignments:

- **The KEK:** Key Vault Crypto Service Encryption User, assigned on the key alone, not on the vault. The assignment
  survived deleting and recovering the key.
- **The secrets vault:** a custom role with only the seven secret data actions the gateway uses. Key Vault Secrets
  Officer also grants backup and restore, which the gateway doesn't need.

```json
{
  "Name": "KeysGateway secrets",
  "IsCustom": true,
  "Description": "The secret data actions of the KeysGateway Azure secrets store.",
  "Actions": [],
  "NotActions": [],
  "DataActions": [
    "Microsoft.KeyVault/vaults/secrets/getSecret/action",
    "Microsoft.KeyVault/vaults/secrets/setSecret/action",
    "Microsoft.KeyVault/vaults/secrets/readMetadata/action",
    "Microsoft.KeyVault/vaults/secrets/update/action",
    "Microsoft.KeyVault/vaults/secrets/delete",
    "Microsoft.KeyVault/vaults/secrets/recover/action",
    "Microsoft.KeyVault/vaults/secrets/purge/action"
  ],
  "NotDataActions": [],
  "AssignableScopes": [ "/subscriptions/<subscription-id>/resourceGroups/<resource-group>" ]
}
```

Create it with `az role definition create --role-definition @keysgateway-secrets-role.json` and assign it on the
secrets vault. Leave out `purge/action` if the gateway should never purge. Records then stay soft-deleted until the
retention period ends, as described above.

**Credentials.** Set `Backends:<name>:AzureCredential`:

| Kind | Use it for |
|---|---|
| `ManagedIdentity` | Azure VMs, App Service, Container Apps. Empty `ClientId` for the system-assigned identity, or the client id of a user-assigned identity. |
| `WorkloadIdentity` | AKS with workload identity. Reads `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` and `AZURE_FEDERATED_TOKEN_FILE` unless set in the configuration. |
| `ClientCertificate` | A service principal outside Azure. Needs `TenantId`, `ClientId` and `CertificatePath` (PEM, or PFX without a password). |
| `AzureCli`, `Default` | Development only; refused in Production mode. |

Client secrets are not supported.

## TLS certificates

| Endpoint | Files | Settings |
|---|---|---|
| KMIP server | certificate (PEM) and private key (PEM, not encrypted) | `Kmip:CertificatePath`, `Kmip:CertificateKeyPath` |
| KMIP client trust | one or more CA certificates (PEM; a file may hold several) | `Kmip:TrustedClientCaPaths` |
| Vault server | certificate (PEM) and private key (PEM, not encrypted) | `Vault:CertificatePath`, `Vault:CertificateKeyPath` |
| Azure client certificate (optional) | PEM, or PFX without a password | `Backends:<name>:AzureCredential:CertificatePath` |

The KMIP and Vault endpoints can share one certificate.

**Server certificates.**

- Put the DNS names or IP addresses that clients use to reach the gateway in the subject alternative names.
- Use the `serverAuth` extended key usage.
- Only the first certificate in the file is loaded, and there is no setting for intermediate certificates. Issue the
  server certificate directly from a CA that the clients trust, or check that your clients can build the chain.
- The private key must be unencrypted PEM, because there is no password setting. Make the key file readable only by
  the account that runs the server.

**Client certificates (KMIP).** Client certificates are mandatory.

- The chain is validated against `TrustedClientCaPaths` only; the operating system's trust store is not used.
- The certificate must allow client authentication: the `clientAuth` extended key usage, or no extended key usage.
- A client rule maps the certificate to a namespace, for example by its subject CN. See
  [`Kmip:ClientRules`](configuration.md#kmipclientrules).
- Revocation is not checked by default (`Kmip:RevocationMode` `NoCheck`). To revoke a single client at once, remove or
  pin its client rule.

**Rotation.** When you replace a certificate, key or CA file in place, the server picks it up within about 30 seconds,
without a restart. New connections use the new files. See
[Reload without restart](configuration.md#reload-without-restart).

For a trial, `KeysGateway.Server cert create --out-dir <dir> --host <gateway-host>` makes an authority, a server
certificate and a client certificate (see [Command-line reference](cli.md#cert-create)); the installers offer it too.
A test PKI with OpenSSL (EC P-256, as used by the container smoke test). For production, use your own CA:

```sh
# CA
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 365 \
  -subj "/CN=<ca-name>" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"

# Server certificate
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server.key -out server.csr -subj "/CN=<gateway-host>"
printf 'subjectAltName=DNS:<gateway-host>\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n' > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 365 -extfile server.ext

# Client certificate for pg_tde; its CN is matched by a client rule
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout client.key -out client.csr -subj "/CN=<client-certificate-cn>"
printf 'extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n' > client.ext
openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out client.pem -days 365 -extfile client.ext
```

## Token pepper, tokens and KMIP credentials

The server binary creates these secrets itself. Run the commands in a terminal whose output is not logged: they print
secrets once.

**Token pepper.** A random 32-byte value in base64. The server reads it from the file named by
`Vault:TokenPepperFile` or, if no file is set, from `KEYSGATEWAY_TOKEN_PEPPER` (or the variable named by
`Vault:TokenPepperEnvironmentVariable`). It is required whenever the Vault API is enabled.

```sh
KeysGateway.Server pepper create                          # prints it
KeysGateway.Server pepper create --out <path-to-pepper>   # writes a new file (owner-only on Linux), prints nothing secret
```

Store the output in your secret store, and give it to the server as a file or an environment variable. A file is
preferable (see the service sections below). Changing the pepper later invalidates every token hash and KMIP credential
hash.

**Vault tokens.** With the pepper in the environment:

```sh
export KEYSGATEWAY_TOKEN_PEPPER='<pepper>'
KeysGateway.Server token create [<pepper-variable>]
```

The output has two lines:

```text
Token (give it to the client; it is not stored anywhere): <token>
TokenHash (put this in the configuration):                <token-hash>
```

Put `<token-hash>` into `Vault:Tokens:<n>:TokenHash`. Give the token to the client. `<pepper-variable>` is needed only
if the pepper is in a variable other than `KEYSGATEWAY_TOKEN_PEPPER`. If the gateway reads the pepper from a file, read it
from the same file: `KeysGateway.Server token create --pepper-file <path-to-pepper>`.

**KMIP client-rule credentials** (optional, for clients that always send a KMIP header credential):

```sh
KeysGateway.Server kmip-credential create <username> [<pepper-variable>] [--pepper-file <path-to-pepper>]
```

It prints `CredentialUsername`, the password (once) and `CredentialPasswordHash`. Put the user name and the hash into
the client rule, and give the password to the client. The hash uses the pepper in
the file named by `Kmip:CredentialPepperFile` if that is set, otherwise in the variable named by
`Kmip:CredentialPepperEnvironmentVariable` (default `KEYSGATEWAY_TOKEN_PEPPER`), so create it with the same pepper the
server will use. `Kmip:CredentialPepperFile` is independent of `Vault:TokenPepperFile`: set both to the same file.

On Windows PowerShell, set the variable with `$env:KEYSGATEWAY_TOKEN_PEPPER = '<pepper>'`.

## License key

An Internal Server or Public Server license is backed by a license key ([License keys](installation.md#license-keys)).
The server only reports it: at start-up, and again when the configuration or the key file changes, it logs which
license it runs under (events 7300 to 7305), or "No license key found. The product may be used only for evaluation or
under a non-commercial license". It never stops or limits anything. The installers ask for the key themselves; in
every other deployment you put it in place:

| Deployment | Where the key goes |
|---|---|
| XCOPY package | `config/license.key`, next to `appsettings.json` (the launchers use `config` as the content root). Never in the package folder itself |
| Windows service, systemd or any manual installation | `license.key` in the content root (the folder with `appsettings.json`), or any path named by [`KeysGateway:License:KeyFile`](configuration.md#license). The service account must be able to read it |
| Container | `license.key` in the configuration directory that you mount at `/etc/keysgateway`; or a secret mounted anywhere, with `KeysGateway__License__KeyFile` set to its path |
| Packages installed without `install.sh` | `/etc/keysgateway/license.key`, `root:keysgateway`, mode 0640 |

The file holds the key as you received it (see [Configuration](configuration.md#license) for the accepted forms). It is
configuration with a secret in it: keep it out of images, version control and logs. Check it with
[`license check`](cli.md#license-check); in a container, run it in the same image with the same mounts:

```sh
docker run --rm -v <config-dir>:/etc/keysgateway:ro keysgateway:1.0.0 license check
```

**Kubernetes.** Keep the key in a Secret and mount it as a file. The key never goes into an environment variable's
value, a ConfigMap or the image; only the path is configured:

```sh
kubectl create secret generic keysgateway-license --from-file=license.key=<path-to-key-file>
```

```yaml
# in the pod spec; the configuration is mounted at /etc/keysgateway as for any container
securityContext:
  runAsUser: 1654
  fsGroup: 1654
containers:
  - name: keysgateway
    image: keysgateway:1.0.0
    env:
      - name: KeysGateway__License__KeyFile
        value: /run/secrets/license/license.key
    volumeMounts:
      - { name: license, mountPath: /run/secrets/license, readOnly: true }
volumes:
  - name: license
    secret:
      secretName: keysgateway-license
      defaultMode: 0440
```

(Not tested on Kubernetes.) The server notices a changed secret (the file is polled every 30 seconds) and checks it
again without a restart; the path itself is an environment variable and needs a restart to change.

## Build and publish

Build from the repository root with the .NET 10 SDK:

```sh
dotnet publish src/KeysGateway.Server/KeysGateway.Server.csproj -c Release -r linux-x64 --self-contained false -o <install-dir>
```

Use `-r win-x64` for Windows. The output is framework-dependent and needs the ASP.NET Core 10 runtime on the target.
It contains `KeysGateway.Server` (`KeysGateway.Server.exe` on Windows), `KeysGateway.Server.dll` and
`appsettings.example.json`. The example file is not read by the server; keep your own `appsettings.json` in a separate
configuration directory.

## Run as a Windows service

The [Windows installer](installation.md#windows-installer) does everything in this section. Follow these manual steps for
an XCOPY package or a build of your own.

The server integrates with the Windows service manager under the service name `KeysGateway`. Outside a service manager
the integration does nothing, so the same binary also runs in a console.

Suggested layout, with the permissions the Windows installer sets:

| Path | Contents | Who has access |
|---|---|---|
| `C:\Program Files\KeysGateway` | the published files | `SYSTEM` and Administrators full control; Users and the service account read and execute |
| `C:\ProgramData\KeysGateway` | `appsettings.json`, certificates | `SYSTEM` and Administrators full control; the service account read and execute; nobody else |
| `D:\KeysGatewayData` (any local disk) | SQLite databases and backups | `SYSTEM` and Administrators full control; the service account modify; nobody else |

**Do not keep the inherited permissions.** A folder created under `C:\ProgramData` inherits read access for every local
user and the right to create files in it; a folder created directly under a drive root such as `D:\` inherits modify
access for Authenticated Users. With those rights any local user can read the server's private keys and the databases,
and can create `appsettings.Production.json` in the configuration directory. The server loads that file as
configuration and applies changes to it while it runs, so a local user could add a trusted client CA and a client rule
of their own and read every key. Remove inheritance and grant exactly the rights above, as the commands below do.

A Windows service starts in `C:\Windows\System32`, so pass the configuration directory with `--contentRoot`.
Relative paths in the configuration resolve against it; the examples here use absolute paths.

Create the service with a virtual service account (run in an elevated PowerShell):

```powershell
sc.exe create KeysGateway binPath= '"C:\Program Files\KeysGateway\KeysGateway.Server.exe" --contentRoot "C:\ProgramData\KeysGateway"' start= auto obj= "NT SERVICE\KeysGateway"
sc.exe description KeysGateway "KeysGateway KMIP server and Vault-compatible KV v2 API"
sc.exe failure KeysGateway reset= 86400 actions= restart/60000
```

Then create the folders, already locked, in the same elevated PowerShell (Windows PowerShell 5.1 or PowerShell 7).
Paste the whole block: it stops at the first error.

```powershell
& {
$ErrorActionPreference = 'Stop'
# The account NT SERVICE\KeysGateway exists once the service does.
$service = ([System.Security.Principal.NTAccount] 'NT SERVICE\KeysGateway').Translate([System.Security.Principal.SecurityIdentifier]).Value
# Owner: the Administrators (BA). No inherited entries (P). Full control (FA) for SYSTEM (SY) and the Administrators;
# read and execute (0x1200a9) or modify (0x1301bf) for the Users (BU) and the service account. Everything created in
# a folder inherits its entries (OICI).
$folders = [ordered]@{
    'C:\Program Files\KeysGateway' = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1200a9;;;$service)"
    'C:\ProgramData\KeysGateway'   = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;$service)"
    'D:\KeysGatewayData'           = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;$service)"
}
foreach ($path in $folders.Keys) {
    if (Test-Path -LiteralPath $path) { throw "$path already exists (see below)." }
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetSecurityDescriptorSddlForm($folders[$path])
    $folder = New-Object System.IO.DirectoryInfo $path
    # The folder has these permissions from the moment it exists.
    if ($PSVersionTable.PSVersion.Major -ge 6) { [System.IO.FileSystemAclExtensions]::Create($folder, $security) } else { $folder.Create($security) }
    # Create does nothing to a folder or link that someone else created a moment before.
    $owner = (Get-Acl -LiteralPath $path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    $isLink = (Get-Item -LiteralPath $path -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint
    if ($isLink -or $owner -ne 'S-1-5-32-544' -or (Get-ChildItem -LiteralPath $path -Force)) { throw "$path was created by someone else: delete it and start again." }
    Write-Host "$path created and locked."
}
}
```

Create the folders after `sc.exe create`: the account `NT SERVICE\KeysGateway` exists only once the service does.
Then copy the program, the configuration, certificates and keys into them; every file inherits the locked permissions.

Why this way: any local user can create `C:\ProgramData\KeysGateway` or `D:\KeysGatewayData` before you. A folder made
with `New-Item` and locked afterwards has, for a moment, the inherited rights (modify for Authenticated Users below
`D:\`). In that moment another user can open it, keep the handle after the lock, later move the folder away and put
their own in its place. A folder created with its permissions has no such moment, and nobody else can move or
replace it afterwards.

If the block stops because a folder already exists, find out who created it. A folder you did not create: delete it
and start again. A folder that an earlier installation of yours left behind: rename it (for example to
`KeysGateway.old`), run the block again, and copy back only the files you need after checking them (in `cmd.exe`,
`dir /q /s /a` shows each owner). Check the result with `icacls "C:\ProgramData\KeysGateway"`: it must list no
`BUILTIN\Users`, `Authenticated Users` or `Everyone` entry, and no entry marked `(I)` (inherited). For a log folder
(`Logging:File:Path`) outside these folders, add it to the list with the data folder's entries (modify for the
service account).

Give the service the token pepper in a file, not in the service's `Environment` registry value: that registry key is
readable by `BUILTIN\Users`, so every local user could read the pepper there. Put the file in a directory that only
`SYSTEM`, the Administrators and `NT SERVICE\KeysGateway` can read, and point `Vault:TokenPepperFile` at it:

```powershell
& {
$ErrorActionPreference = 'Stop'
# Inside the locked configuration folder, which nobody else can add to.
$dir = 'C:\ProgramData\KeysGateway\secrets'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
icacls $dir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "NT SERVICE\KeysGateway:(OI)(CI)R"
if ($LASTEXITCODE -ne 0) { throw "icacls failed on $dir." }
& 'C:\Program Files\KeysGateway\KeysGateway.Server.exe' pepper create --out "$dir\token-pepper"
if ($LASTEXITCODE -ne 0) { throw 'pepper create failed.' }
}
```

Create the file after the directory ACL is set, so it inherits it; the block stops at the first error. Then set `"Vault": { "TokenPepperFile": "C:\\ProgramData\\KeysGateway\\secrets\\token-pepper" }`
in `appsettings.json`, and the same file for `"Kmip": { "CredentialPepperFile": ... }` if a client rule has a credential
(the two settings do not share a default, so set both). Instead of `appsettings.json` you can pass
`--KeysGateway:Vault:TokenPepperFile=...` and `--KeysGateway:Kmip:CredentialPepperFile=...` in the service's command
line. Start the service with `sc.exe start KeysGateway`. The `admin`, `token create` and `kmip-credential create`
commands run in a console need the same settings (or `--pepper-file`). These Windows commands have not yet been verified on a running service.

Do not put secrets into the service's `Environment` registry value: every local user can read it. This applies to the
token pepper, to client secrets and to the development key. Prefer the machine's own identity for cloud access (a
managed identity, or an AWS role through an instance profile). The one exception is the Development backend of an
evaluation installation, whose key the Windows installer stores there; see
[Evaluation mode](installation.md#evaluation-mode). Never use that backend for production keys.

If the configuration is invalid, the service stops at once. The list of errors goes to standard error, before the
service integration starts, so run the same command line in a console (with the same environment variables) to see it.

## Run under systemd

The [Linux packages](installation.md#linux-packages) install a unit like the one below, with more sandboxing, and create the
user, the directories and the pepper. Follow these manual steps for an XCOPY package or a build of your own.

The server supports `Type=notify`: it tells systemd that it is ready once the host has started, which is after the
configuration has been validated and the backends have been checked. If the configuration is invalid, it exits with
code 1 and the errors are in the journal.

Suggested layout:

| Path | Contents | Owner and mode |
|---|---|---|
| `/opt/keysgateway` | the published files | `root`, read-only |
| `/etc/keysgateway` | `appsettings.json`, certificates | readable by the `keysgateway` user; keys 0600 |
| `/etc/keysgateway/keysgateway.env` | the secret environment variables | `root`, 0600 |
| `/var/lib/keysgateway` | SQLite databases and backups | `keysgateway`, 0700 |

Create the user and directories:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin keysgateway
sudo install -d -o keysgateway -g keysgateway -m 0700 /var/lib/keysgateway
```

The preferred way to give the service the pepper is a systemd credential. systemd copies the file into a private,
memory-backed directory that only the service can read, and exposes it as `%d/token-pepper`; the file itself can stay
readable by `root` only:

```sh
sudo install -d -m 0700 /etc/keysgateway/secrets
sudo /opt/keysgateway/KeysGateway.Server pepper create --out /etc/keysgateway/secrets/token-pepper
```

The unit below uses `LoadCredential=` and passes the path with `--KeysGateway:Vault:TokenPepperFile` and
`--KeysGateway:Kmip:CredentialPepperFile` (the KMIP one is needed only if a client rule has a credential; the two
settings do not share a default). The `LoadCredential`
setup has not yet been verified on a running service.

Alternatively, keep the pepper in an environment file (`/etc/keysgateway/keysgateway.env`, mode 0600, owned by `root`) and
use `EnvironmentFile=` instead of `LoadCredential=`:

```sh
KEYSGATEWAY_TOKEN_PEPPER=<pepper>
```

`/etc/systemd/system/keysgateway.service`:

```ini
[Unit]
Description=KeysGateway KMIP server and Vault-compatible KV v2 API
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=keysgateway
Group=keysgateway
WorkingDirectory=/etc/keysgateway
LoadCredential=token-pepper:/etc/keysgateway/secrets/token-pepper
ExecStart=/opt/keysgateway/KeysGateway.Server --contentRoot /etc/keysgateway --KeysGateway:Vault:TokenPepperFile=%d/token-pepper --KeysGateway:Kmip:CredentialPepperFile=%d/token-pepper
Restart=on-failure
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

systemd reads the credential file as root before it starts the process, so the file can stay readable by root only. With
the environment file instead, replace `LoadCredential=` by `EnvironmentFile=/etc/keysgateway/keysgateway.env` and drop
the two `--KeysGateway:...PepperFile` arguments. `admin` commands run outside the unit do not get the credential, so
run them as root with the file's real path:
`sudo /opt/keysgateway/KeysGateway.Server admin <command> --contentRoot /etc/keysgateway --KeysGateway:Vault:TokenPepperFile=/etc/keysgateway/secrets/token-pepper --KeysGateway:Kmip:CredentialPepperFile=/etc/keysgateway/secrets/token-pepper`
(see [Command-line reference](cli.md#admin)). This has not yet been verified on a running service. Start the service and follow its log:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now keysgateway
journalctl -u keysgateway -f
```

There is no reload signal. To change reloadable settings, edit the files (see
[Reload without restart](configuration.md#reload-without-restart)); for everything else, restart the service. The
server listens on ports below 1024 only if you configure them; the defaults need no extra capabilities.

## Container image

The image is defined in `src/KeysGateway.Server/Dockerfile`.

| Property | Value |
|---|---|
| Base image | `mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled`, pinned by digest: no shell, no package manager |
| User | `app`, UID 1654 (not root) |
| Server | `/app`, started with `dotnet /app/KeysGateway.Server.dll` |
| Content root | `/etc/keysgateway`: mount the configuration directory here, read-only |
| Data volume | `/var/lib/keysgateway`, owned by UID 1654, mode 0700 (a new named volume takes both; give a bind-mounted directory the same) |
| Exposed ports | 5696 (KMIP), 8200 (Vault), 8201 (health, if `Health:Url` uses it) |
| `HEALTHCHECK` | none (no shell or curl); use the orchestrator's HTTP probes |

`ASPNETCORE_HTTP_PORTS` is cleared, because the gateway binds its own endpoints. `ASPNETCORE_CONTENTROOT` and
`DOTNET_CONTENTROOT` are both set to `/etc/keysgateway`, so the server and the `admin` commands read the same
configuration.

**Released images** on `ghcr.io/allied-bits-ltd/keysgateway` carry a signed build-provenance attestation; the release
notes list the digest of the image index and of each platform image. Pull by digest and verify before use:

```sh
gh attestation verify oci://ghcr.io/allied-bits-ltd/keysgateway:<version> --repo Allied-Bits-Ltd/KeysGateway
```

**Build** from the repository root (the build needs the solution-wide files), with the release date of the build, the
UTC date of the commit you build (the build fails without it):

```sh
docker build -f src/KeysGateway.Server/Dockerfile \
  --build-arg RELEASE_DATE=$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%d) -t keysgateway:1.0.0 .
```

The release date is compiled into the server: the license check compares it with the update limit of a key. The build
context of a container has no `.git` to read it from, so the image build requires `RELEASE_DATE` (`yyyy-MM-dd`) and
fails without it. The command above gives the UTC date of the commit; use the date of the release for a release build.

**Prepare the configuration directory.** It holds `appsettings.json`, the certificates and, for a purchased license,
`license.key` (or mount the key as a secret, see [License key](#license-key)). In the configuration, use
the container paths: `/etc/keysgateway/...` for certificates and `/var/lib/keysgateway/...` for databases and
backups. The files must be readable by UID 1654; the tested setup used owner 1654, mode 0700 for the directory, 0600
for `appsettings.json` and the private key, and 0644 for certificates.

**Create the secrets with the image:**

```sh
docker run --rm keysgateway:1.0.0 pepper create
docker run --rm -e KEYSGATEWAY_TOKEN_PEPPER keysgateway:1.0.0 token create
```

`-e KEYSGATEWAY_TOKEN_PEPPER` without a value passes the variable from your shell, so the pepper does not appear on the
command line.

**Run** with a read-only root file system and no capabilities:

```sh
docker run -d --name keysgateway \
  --read-only --tmpfs /tmp --cap-drop ALL \
  -v <config-dir>:/etc/keysgateway:ro \
  -v keysgateway-data:/var/lib/keysgateway \
  --env-file <path-to-secrets.env> \
  -p 5696:5696 -p 8200:8200 -p 8201:8201 \
  keysgateway:1.0.0
```

- `<path-to-secrets.env>` holds `KEYSGATEWAY_TOKEN_PEPPER=<pepper>` and, for cloud backends, any credential
  variables. Use your orchestrator's secret store where you have one. Values passed with `-e` are visible in
  `docker inspect`.
- Cloud credentials are best supplied by the platform (an instance profile, ECS task role, IRSA, managed identity or
  workload identity), not as variables.
- This exact setup (read-only root, `--tmpfs /tmp`, `--cap-drop ALL`, configuration mounted read-only, a data volume)
  passed the container smoke test with pg_tde, including restarts. `--security-opt no-new-privileges` is advisable but
  has not been tested with the image.

**Probes.** Set `Health:Url` to `http://0.0.0.0:8201` and probe `/health/live` (liveness) and `/health/ready`
(readiness). Readiness answers 503 until the first check has run, and whenever a namespace or backend is unhealthy.
A Kubernetes example (not tested on Kubernetes):

```yaml
livenessProbe:
  httpGet: { path: /health/live, port: 8201 }
  periodSeconds: 10
readinessProbe:
  httpGet: { path: /health/ready, port: 8201 }
  periodSeconds: 10
```

**Admin commands** run in the same image, against the same configuration and data volume. They build the same
runtime as the server, so they need the same environment variables (for example the token pepper when the Vault API is
enabled):

```sh
docker run --rm --read-only --cap-drop ALL \
  -v <config-dir>:/etc/keysgateway:ro -v keysgateway-data:/var/lib/keysgateway \
  --env-file <path-to-secrets.env> \
  keysgateway:1.0.0 admin check
```

`admin check --deep` ran this way on the live volume of a running gateway in the smoke test. For `admin backup`, mount a
writable directory and pass it with `--out`, for example `-v <backup-dir>:/backup` and `admin backup --out /backup`.
See the [Command-line reference](cli.md).

## Ports and firewall

| Port | Who connects | Notes |
|---|---|---|
| 5696/tcp (KMIP) | KMIP clients such as pg_tde | mutual TLS; clients without a certificate from a trusted CA are refused during the handshake |
| 8200/tcp (Vault) | Vault clients | HTTPS; token authentication; also serves `/health/*` and the unauthenticated `sys/health` |
| health port (for example 8201/tcp) | the orchestrator or monitoring | plain HTTP; answers only `/health/*` and gives 404 for everything else |

Outbound, the server needs HTTPS access to the AWS KMS and Secrets Manager endpoints of the configured Regions, or to
the Key Vault endpoints and Microsoft Entra ID. With `Kmip:RevocationMode` `Online`, it also fetches the CRLs or OCSP
responses named in client certificates.

## First start

**Prepare the configuration.** `config init` writes a starter `appsettings.json` from non-secret inputs (backend,
region or key, data directory, certificate paths, pepper file), and `config validate` checks it offline, without
opening a database or contacting a cloud service. For example, for the AWS backend:

```text
KeysGateway.Server config init --out /etc/keysgateway/appsettings.json --backend aws --aws-region <region> --aws-kms-key <key-arn> \
  --data-dir /var/lib/keysgateway --server-cert /etc/keysgateway/server.pem --server-key /etc/keysgateway/server.key \
  --client-ca /etc/keysgateway/client-ca.pem --pepper-file /etc/keysgateway/token-pepper
KeysGateway.Server config validate --contentRoot /etc/keysgateway
```

Add the KMIP client rules and the Vault tokens to the file, and run `config validate` again; it exits with 0 when the
configuration is valid and with 1 and a list of problems when it is not. See [config init](cli.md#config-init) and
[config validate](cli.md#config-validate).

1. **Validation.** The server checks the configuration and prints every problem it finds without opening a database
   or a store, then exits with code 1. When those offline problems are fixed, the next start can report problems that
   need the stores, for example a database that cannot be opened. Nothing listens until the configuration is valid.
   `config validate` runs the offline part. See [Start-up errors](configuration.md#start-up-errors).
2. **Databases.** It opens the SQLite databases and creates missing ones. In Production mode, creating a new, empty
   database logs a warning; on a restart this usually means a missing volume or a wrong path.
3. **Backend checks.** It checks every material store and key protector (20 seconds each). In Production mode an Unsafe
   result stops the start; an unreachable backend only logs a warning. See
   [Start-up checks](configuration.md#start-up-checks-of-the-backends).
4. **Listeners.** It starts the KMIP listener, the Vault API and the health endpoint. Under systemd it reports ready
   when the host has started. `/health/ready` answers 503 until its first check run has finished.
5. **Root keys.** Each namespace gets its root key on its first request: the server generates it, wraps it with the
   KEK and stores it in the metadata store (log event 1011). The readiness check counts a namespace without a root key
   yet as healthy.

**Pin the root key.** After the first request in a namespace, the server logs this warning once per process
(event 1010):

```text
The root key of namespace <namespace> is not pinned. To detect a replaced root key document, set RootKeyCheck of this namespace to <check-value>
```

`admin check` prints the same value. Copy it into `Namespaces:<namespace>:RootKeyCheck` and restart the server. From
then on, a replaced root key document makes the namespace refuse requests and fail readiness, and a missing one is not
silently replaced by a new root key. See [Operations](operations.md) and [Security](security.md).

**Connect a client.** See [Clients](clients.md) for pg_tde and other clients.

## Several instances

The SQLite metadata store lives on one host's local disk. Across hosts, run KeysGateway **active-passive**: one active
instance, and a standby that takes over the data volume, for example a Kubernetes StatefulSet with a `ReadWriteOnce`
volume, or a VM with a replicated disk. A metadata store that several hosts can write to at once is not available yet.

What the code does support:

- The reconciler is safe to run on several instances; its work is idempotent.
- If two instances create a namespace's root key at the same moment, the second one uses the first one's key.

With more than one instance serving the same namespace, note that another instance may still serve a copy of a
destroyed object's material from its cache: until it restarts (ciphertext cache), or for at most `Cache:PlaintextTtl`
(plaintext cache; zeroed in memory within a quarter TTL more). See [Limitations](limitations.md).

## Backups and upgrades

**What to back up.**

| Data | How |
|---|---|
| SQLite metadata stores | `admin backup --out <dir>` (online backup, safe while the server runs); keep copies off the host |
| `SqliteMaterial` stores | the scheduled backups in `BackupDirectory`, plus `admin backup`; copy them off the host |
| Cloud material (Secrets Manager, Key Vault secrets) | the backend's own replication and backup |
| The KEK | protect it from deletion (AWS key policy, Azure purge protection); it cannot be backed up |
| Configuration and certificates | your configuration management; keep `RootKeyCheck` values with them |

To restore a SQLite backup, stop the gateway, remove the database's `-wal` and `-shm` files, and copy the backup over
the database file. If the metadata store is lost entirely, `admin rebuild-metadata` re-creates it from the material
records. See [Operations](operations.md) and the [Command-line reference](cli.md).

**Upgrades.**

1. Run `admin backup --out <dir>` and `admin check`, and keep the result.
2. Stop the gateway, replace the binaries or the image, and start it with the same configuration and data directory.
3. If a new version changes the schema of an existing metadata database, the server writes a backup next to the file
   first, named `<path>.pre-schema-v<N>-<timestamp>.bak`.
4. Run `admin check` again and watch `/health/ready`.
