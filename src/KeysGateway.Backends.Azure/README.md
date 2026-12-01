# KeysGateway.Backends.Azure

Azure backends for KeysGateway, over the official Azure SDK for .NET.

- `AzureKeyVaultKeyProtector`: wraps data-encryption keys with a Key Vault key, using A256KW (recommended) or
  RSA-OAEP-256.
- `AzureKeyVaultSecretsMaterialStore`: stores protected material records as Key Vault secrets.

Authentication uses `Azure.Identity`.

## License

Dual-licensed under the PolyForm Noncommercial License 1.0.0 or the PolyForm Free Trial License 1.0.0, or under a
commercial license from Allied Bits Ltd. See `LICENSE.md` in the package. The package requires license acceptance.

KeysGateway uses no third-party libraries apart from the official cloud SDKs and the standard .NET and ASP.NET Core
libraries.
