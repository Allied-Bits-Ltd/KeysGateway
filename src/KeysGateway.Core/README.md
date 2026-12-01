# KeysGateway.Core

The protocol-neutral service layer of KeysGateway, shared by the KMIP server and the Vault-compatible API.

- `ManagedObjectService`: the KMIP-style object lifecycle (register, create, locate, get, activate, revoke, destroy).
- `KvService`: the versioned secrets behind the Vault KV v2 API.
- Envelope protection: every key is encrypted with its own data-encryption key, which the namespace's key protector
  wraps.
- Metadata integrity: every metadata document and index entry carries a MAC from a per-namespace root key, and names are
  stored as keyed hashes. `NamespaceOptions.RootKeyCheck` pins the root key.
- Namespaces (`GatewayNamespace`, `NamespaceRegistry`) and principals with permissions.
- Admin tools: `MetadataConsistencyChecker` and `MetadataRebuilder`.
- In-memory stores and a development key protector, for tests only.

## License

Dual-licensed under the PolyForm Noncommercial License 1.0.0 or the PolyForm Free Trial License 1.0.0, or under a
commercial license from Allied Bits Ltd. See `LICENSE.md` in the package. The package requires license acceptance.

KeysGateway uses no third-party libraries apart from the official cloud SDKs and the standard .NET and ASP.NET Core
libraries.
