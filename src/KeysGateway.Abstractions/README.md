# KeysGateway.Abstractions

The domain model and backend contracts of KeysGateway, a KMIP server and Vault-compatible KV v2 API in front of cloud
key management services.

Reference this package to implement your own backend:

- `IMaterialStore`: stores protected key material records (for example AWS Secrets Manager or Azure Key Vault secrets).
- `IMetadataStore`: stores the signed metadata documents and index entries (for example SQLite or a SQL database).
- `IKeyProtector`: wraps and unwraps data-encryption keys with a key encryption key (for example AWS KMS or Azure Key
  Vault keys).
- `IBackendHealthCheck`: reports backend health for the readiness endpoint.

It also holds the identifiers (`NamespaceId`, `ObjectId`, `MaterialRecordId`), `KeyMaterial` (a pinned, zeroed buffer)
and the object states. The package has no dependencies beyond .NET.

## License

Dual-licensed under the PolyForm Noncommercial License 1.0.0 or the PolyForm Free Trial License 1.0.0, or under a
commercial license from Allied Bits Ltd. See `LICENSE.md` in the package. The package requires license acceptance.

KeysGateway uses no third-party libraries apart from the official cloud SDKs and the standard .NET and ASP.NET Core
libraries.
