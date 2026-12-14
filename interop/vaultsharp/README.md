# VaultSharp interoperability tool

A console program that runs the KV v2 interop scenario, or with `--scenario transit` the Transit scenario (see
`interop/vault-clients/README.md`), with VaultSharp 1.17.5.1. It is a test tool only: it is not part of the gateway solution, and its own
`Directory.Build.props` and `Directory.Packages.props` keep it out of the repository's build settings and central
package list.

With `--cacert`, the server certificate must chain to that CA (custom trust store, no system roots) and match the host
name. Validation is not skipped.

```powershell
dotnet build interop\vaultsharp\VaultSharpInterop.csproj -o interop\vaultsharp\bin
$env:KG_VAULT_TOKEN = "<token>"; $env:KG_VAULT_SCOPED_TOKEN = "<token limited to the tde mount>"
interop\vaultsharp\bin\VaultSharpInterop.exe --addr https://<host>:8200 --cacert <ca.pem> --target gateway
interop\vaultsharp\bin\VaultSharpInterop.exe --scenario transit --addr https://<host>:8200 --cacert <ca.pem> --target gateway
```

The Transit scenario uses the mount `transit` and needs only `KG_VAULT_TOKEN`. VaultSharp sends every option of its
request models, so the gateway sees `auto_rotate_period: 0`, `exportable: false` and `allow_plaintext_backup: false` on
create and config, `min_decryption_version: 0` and `min_encryption_version: 0` on config, and `key_version: 0` on
rewrap; all are accepted, as by Vault.
