# KeysGateway.Storage.Sqlite

SQLite stores for KeysGateway, for single-host deployments on local disk.

- `SqliteMetadataStore`: the metadata store.
- `SqliteMaterialStore`: a material store for development and small single-host setups. It keeps one copy, so
  configure backups (`BackupToAsync`).
- Database files are created with owner-only permissions.

Uses `Microsoft.Data.Sqlite`.

## License

Dual-licensed under the PolyForm Noncommercial License 1.0.0 or the PolyForm Free Trial License 1.0.0, or under a
commercial license from Allied Bits Ltd. See `LICENSE.md` in the package. The package requires license acceptance.

KeysGateway uses no third-party libraries apart from the official cloud SDKs and the standard .NET and ASP.NET Core
libraries.
