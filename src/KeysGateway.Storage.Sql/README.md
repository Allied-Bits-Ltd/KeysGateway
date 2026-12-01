# KeysGateway.Storage.Sql

A provider-neutral SQL metadata store for KeysGateway over plain ADO.NET (`System.Data.Common`).

`SqlMetadataStore` implements `IMetadataStore` with compare-and-swap updates. An `ISqlDialect` supplies the
provider-specific SQL. `KeysGateway.Storage.Sqlite` builds on it. The package references no database driver; the
application brings its own.

## License

Dual-licensed under the PolyForm Noncommercial License 1.0.0 or the PolyForm Free Trial License 1.0.0, or under a
commercial license from Allied Bits Ltd. See `LICENSE.md` in the package. The package requires license acceptance.

KeysGateway uses no third-party libraries apart from the official cloud SDKs and the standard .NET and ASP.NET Core
libraries.
