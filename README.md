<p align="center">
  <img src="assets/keysgateway-512.png" alt="KeysGateway logo" width="128" height="128">
</p>

# KeysGateway

[![CI](https://github.com/Allied-Bits-Ltd/KeysGateway/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Allied-Bits-Ltd/KeysGateway/actions/workflows/ci.yml)

KeysGateway is a key-management gateway. It gives databases and applications a **KMIP server** and a
**HashiCorp-Vault-compatible API** (KV v2 secrets and a Transit encryption engine), and keeps the keys in cloud key-management services:

- **AWS:** KMS wraps the keys; Secrets Manager stores them.
- **Azure:** Key Vault keys wrap them; Key Vault secrets store them.
- **Local:** SQLite stores. With a cloud KEK they suit small single-host setups; with the development key protector
  they are for development only (Production mode refuses it).

Its first target client is [Percona pg_tde](https://docs.percona.com/pg-tde/) (Transparent Data Encryption for
PostgreSQL), which can use either protocol.

The Vault API also serves a **Transit engine**: encryption as a service, with versioned AES-256-GCM keys that never
leave the gateway (encrypt, decrypt, rewrap, data keys, batches). See
[Transit keys](docs/guide/concepts.md#transit-keys-vault).

KeysGateway is written in C# for .NET 10. It uses the official AWS and Azure SDKs, Microsoft's .NET and ASP.NET Core
libraries (including `Microsoft.Data.Sqlite` with SQLite), and the Allied Bits [Tlumach](https://github.com/Allied-Bits-Ltd/tlumach-net) library for message
translations. [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) lists every component.

## How it works

```
 pg_tde / KMIP clients ──mTLS──►  KMIP server ─┐
                                               ├─► core service ─┬─► metadata store (SQLite)
 Vault clients ─────────HTTPS──►  Vault API  ──┘   (namespaces,  ├─► material store (Secrets Manager, Key Vault, SQLite)
                                                    envelopes,   └─► key protector (KMS, Key Vault keys)
                                                    MACs)
```

- Every key is encrypted under its own data-encryption key, which the namespace's key protector (the KEK in the cloud)
  wraps. Plaintext keys exist only in the gateway's memory.
- Metadata (names, states, attributes) is kept apart from the key material and signed with keys derived from a
  per-namespace root key, so a store that is tampered with is detected.
- Clients authenticate with client certificates (KMIP) or tokens (Vault). Rules map each one to a namespace and
  its permissions.

See [Concepts](docs/guide/concepts.md) for the full picture.

## Status

Version 1.0.0, released on 13 December 2026.

| Area | State |
|---|---|
| KMIP 1.0–1.4 and 2.0 over TTLV, mutual TLS | Implemented; OASIS test vectors and a whole-engine fuzzer |
| Vault KV v2 API and the `sys` calls clients make | Implemented |
| Vault Transit engine (`aes256-gcm96` keys) | Implemented; tested with the `vault` and `bao` CLIs, hvac, VaultSharp, Spring Vault, a Kubernetes KMS v2 plugin and Confluent client-side field encryption, and compared request by request with HashiCorp Vault and OpenBao |
| pg_tde 2.2.2 and 2.3.0 | End-to-end tested: KMIP and Vault providers, WAL encryption, rotation, standby, outage |
| Vault clients | Tested with hvac, VaultSharp and the `vault` and `bao` CLIs, and compared with OpenBao and HashiCorp Vault |
| Percona Server for MySQL 8.4 | End-to-end tested: KMIP and Vault keyrings, encrypted tablespaces, redo, undo and binary logs, master key rotation, outage |
| Percona Server for MongoDB 8.0 | End-to-end tested: KMIP and Vault encryption at rest, master key rotation, outage |
| Other KMIP clients | Tested with PyKMIP and the SecureBlackbox KMIP client (KMIP 1.2–1.4) |
| AWS backend | Tested against real KMS and Secrets Manager, including pg_tde end to end with the documented minimum IAM permissions |
| Azure backend | Tested against real Key Vault, including pg_tde end to end with a certificate service principal holding the narrow roles from the deployment guide |
| Container image | Smoke-tested with pg_tde |
| XCOPY packages | Built and tested for Windows and Linux (x64, arm64); run on Windows and in a Linux container |
| Windows installer | Built and signed; the elevated test (install, upgrade, repair and uninstall of the real service) passes on x64 and arm64 |
| Linux packages (`.deb`, `.rpm`) and `install.sh` | Built; tested in systemd containers on Ubuntu 24.04, Debian 12 and Rocky Linux 9. Also tested on real systemd hosts (Ubuntu, and Fedora 44 with SELinux enforcing): `LoadCredential=`, the sandbox, the root wrapper, upgrade and uninstall. They need systemd 248 or later: `install.sh` checks it, the packages installed directly do not |
| Package signing | Authenticode for Windows files; the KeysGateway OpenPGP release key for Linux packages and checksums (see [Security](docs/guide/security.md#the-openpgp-keys)) |

What is not supported is listed in [Limitations](docs/guide/limitations.md).

## Quick start (development)

You need the .NET 10 SDK.

```powershell
dotnet build -c Release
```

1. Create a token pepper, and a Vault token for the pepper:

   ```powershell
   $env:KEYSGATEWAY_TOKEN_PEPPER = (src/KeysGateway.Server/bin/Release/net10.0/KeysGateway.Server pepper create)
   src/KeysGateway.Server/bin/Release/net10.0/KeysGateway.Server token create
   ```

   `token create` prints the token, which you give to the client, and its hash, which goes into the configuration.

2. Write an `appsettings.json` from [`appsettings.example.json`](src/KeysGateway.Server/appsettings.example.json) or
   the development example in [Configuration](docs/guide/configuration.md). You need a server certificate and key for
   the KMIP and Vault endpoints, and a client CA for KMIP.
3. Start the server from the directory that holds `appsettings.json`, in the same shell, so the server sees
   `KEYSGATEWAY_TOKEN_PEPPER`. In production, store the pepper in a secret store, not in a file next to the
   configuration.

   ```powershell
   src/KeysGateway.Server/bin/Release/net10.0/KeysGateway.Server
   ```

4. Point pg_tde or a Vault client at it. See [Clients](docs/guide/clients.md).

For production deployments, use a release package: the Windows installer, the Linux packages or the XCOPY package (see
[Installation](docs/guide/installation.md)), or the container image. For the service, cloud permissions and the
container, see [Deployment](docs/guide/deployment.md) and the [security checklist](docs/guide/security.md). To build
the packages, see [Building the packages](docs/guide/building.md).

## Documentation

The [user guide](docs/guide/README.md):

- [Concepts](docs/guide/concepts.md)
- [Deployment](docs/guide/deployment.md)
- [Installation](docs/guide/installation.md)
- [Building the packages](docs/guide/building.md)
- [Configuration reference](docs/guide/configuration.md)
- [Security](docs/guide/security.md)
- [Clients](docs/guide/clients.md)
- [Operations](docs/guide/operations.md)
- [Command-line reference](docs/guide/cli.md)
- [Troubleshooting](docs/guide/troubleshooting.md)
- [Limitations](docs/guide/limitations.md)

## Repository layout

| Path | Contents |
|---|---|
| `src/KeysGateway.Abstractions` | Domain model and backend contracts |
| `src/KeysGateway.Core` | Object and KV services, envelope protection, metadata integrity, namespaces |
| `src/KeysGateway.Kmip` | TTLV codec, KMIP engine and handlers, TLS listener |
| `src/KeysGateway.Vault` | Vault-compatible KV v2 API (ASP.NET Core endpoints) |
| `src/KeysGateway.Storage.Sql`, `src/KeysGateway.Storage.Sqlite` | Metadata stores; SQLite material store |
| `src/KeysGateway.Backends.Aws`, `src/KeysGateway.Backends.Azure` | Cloud material stores and key protectors |
| `src/KeysGateway.Server` | The server: configuration, hosting, health, admin CLI, container image |
| `setup/` | Build, signing and packaging scripts: XCOPY, Windows installer (Inno Setup), Linux packages and install scripts, installer translations and tests; see [`setup/README.md`](setup/README.md) |
| `tests/` | Unit, contract and integration tests |
| `interop/` | End-to-end and interop scripts (pg_tde, MySQL, MongoDB, Vault clients, container smoke test) |
| `tools/specgen` | Generator of the KMIP tables from the OASIS specifications |

Build and test:

```powershell
dotnet build
dotnet test --solution KeysGateway.slnx
```

## Releases

Releases are tagged `vX.Y.Z` on GitHub. Each release has:

- a [GitHub release](https://github.com/Allied-Bits-Ltd/KeysGateway/releases) whose notes are the version's section of
  the [changelog](CHANGELOG.md);
- the server image `ghcr.io/allied-bits-ltd/keysgateway` for linux/amd64 and linux/arm64;
- the libraries as NuGet packages, with symbols.

The current version is 1.0.0, the first release. [SECURITY.md](SECURITY.md) lists the versions that receive security
fixes.

## Support

- **Bugs and questions:** open a [GitHub issue](https://github.com/Allied-Bits-Ltd/KeysGateway/issues). Include the
  version, the deployment (package, container or build from source), and the relevant log lines at Debug level (see
  [Operations](docs/guide/operations.md#logs-and-event-ids)). Never include keys, secret values, tokens, peppers or
  cloud credentials. The gateway does not log them, but check any configuration you paste.
- **Security problems:** report them privately as described in [SECURITY.md](SECURITY.md), never in a public issue.
- **Commercial licenses and commercial support:** contact the Allied Bits sales department at
  [sales@alliedbits.com](mailto:sales@alliedbits.com) or see [alliedbits.com](https://alliedbits.com).

## License

KeysGateway is source-available, **not** open source. It is licensed under the PolyForm Noncommercial License 1.0.0
or the PolyForm Free Trial License 1.0.0, or under a commercial license from Allied Bits Ltd., which any commercial
deployment needs. See [LICENSE.md](LICENSE.md). Third-party components are listed in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Contributions require a CLA; see [CONTRIBUTING.md](CONTRIBUTING.md).
