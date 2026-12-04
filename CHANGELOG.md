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
- `config init` writes a starter configuration from non-secret inputs, and `config validate` checks a configuration
  offline with the checks of the server's start-up that need no database, store or network.
- User guide.
- Localizable messages: logs, errors, health problems, configuration errors and command output come from
  translation files (English built in), selected with `Localization:Culture`; texts sent to KMIP and Vault clients
  stay English unless `Localization:LocalizeProtocolMessages` is on.
- The token pepper can be read from a file (`Vault:TokenPepperFile`, `Kmip:CredentialPepperFile`) instead of an
  environment variable; `pepper create --out <file>` writes a new owner-only file, and `token create` and
  `kmip-credential create` accept `--pepper-file <file>`.

### Changed

- Relative paths in the configuration resolve against the content root (`--contentRoot`), not the current directory.
