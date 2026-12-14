# KeysGateway.Vault

A HashiCorp-Vault-compatible KV v2 API for KeysGateway, as ASP.NET Core endpoints.

```csharp
app.MapVaultApi();
```

- KV v2 data and metadata endpoints, plus the `sys` calls that clients make (`mounts`, `health`, `seal-status`,
  `leader`, `internal/ui/mounts`).
- Transit mounts (`TransitRequestHandler`): key create, read, list, config, rotate and delete; encrypt, decrypt and
  rewrap, single and batch; datakey.
- Token authentication: tokens are stored only as peppered HMAC hashes (`VaultTokens`, `VaultTokenAuthenticator`).
- `VaultApiOptions` maps mounts to namespaces and sets their write policy.

Tested with Percona pg_tde, hvac, VaultSharp and the `vault` and `bao` CLIs.

## License

Dual-licensed under the PolyForm Noncommercial License 1.0.0 or the PolyForm Free Trial License 1.0.0, or under a
commercial license from Allied Bits Ltd. See `LICENSE.md` in the package. The package requires license acceptance.

KeysGateway uses no third-party libraries apart from the official cloud SDKs and the standard .NET and ASP.NET Core
libraries.
