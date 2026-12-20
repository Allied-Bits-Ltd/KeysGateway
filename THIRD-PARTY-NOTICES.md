# Third-party notices

KeysGateway is licensed under the terms in [LICENSE.md](LICENSE.md). It uses the third-party components below.
This file lists every runtime dependency; each one was approved by the project owner before it was added.

## Runtime dependencies

| Component | Used by | License | Status |
|---|---|---|---|
| .NET runtime and base class libraries | all | MIT | in use |
| `Microsoft.Extensions.DependencyInjection.Abstractions`, `Microsoft.Extensions.Hosting.Abstractions`, `Microsoft.Extensions.Logging.Abstractions`, `Microsoft.Extensions.Options` | all (logging); Core, Kmip, Vault (the others) | MIT | in use |
| ASP.NET Core shared framework (`Microsoft.AspNetCore.App`) | Vault, Server | MIT | in use |
| `AWSSDK.KeyManagementService`, `AWSSDK.SecretsManager`, `AWSSDK.SecurityToken` | Backends.Aws | Apache-2.0 | in use |
| `Azure.Identity`, `Azure.Security.KeyVault.Keys`, `Azure.Security.KeyVault.Secrets` | Backends.Azure | MIT | in use |
| `Microsoft.Data.Sqlite` | Storage.Sqlite | MIT | in use |
| `System.Threading.RateLimiting` | Core | MIT | in use |
| `AlliedBits.Tlumach` (message translations; its source generator runs at build time only) | all | Apache-2.0 | in use |
| `AlliedBits.LicenseKeyLib` (licence key validation) | Licensing, Server, LicenseCheck | Apache-2.0 | in use |
| `Microsoft.Extensions.Hosting.Systemd`, `Microsoft.Extensions.Hosting.WindowsServices` | Server | MIT | in use |
| `SQLitePCLRaw` (bundle, core, provider; dependency of `Microsoft.Data.Sqlite`) | Storage.Sqlite | Apache-2.0 | in use |
| SQLite native library (dependency of `SQLitePCLRaw`) | Storage.Sqlite | Public domain | in use |

### Transitive runtime dependencies

These come in through the packages above (versions as resolved for `KeysGateway.Server` 1.0.0). They are not
referenced directly.

| Component | Brought in by | License | Copyright |
|---|---|---|---|
| `AWSSDK.Core` 4.1.1.2, `AWSSDK.Extensions.Numerics` 4.1.0 | AWS SDK packages | Apache-2.0 | Amazon.com, Inc. or its affiliates |
| `Azure.Core` 1.64.0, `System.ClientModel` 1.16.0 | Azure SDK packages | MIT | Microsoft Corporation |
| `Microsoft.Identity.Client` 4.90.0, `Microsoft.Identity.Client.Extensions.Msal` 4.90.0, `Microsoft.IdentityModel.Abstractions` 8.14.0 | `Azure.Identity` | MIT | Microsoft Corporation |
| `Microsoft.Bcl.AsyncInterfaces` 10.0.10, `System.Memory.Data` 10.0.10, `System.IO.Hashing` 11.0.0 | Azure SDK packages | MIT | Microsoft Corporation |
| `System.Security.Cryptography.ProtectedData` 4.5.0 | `Microsoft.Identity.Client.Extensions.Msal` | MIT (.NET Core license) | Microsoft Corporation |
| `System.ServiceProcess.ServiceController` 10.0.16 | `Microsoft.Extensions.Hosting.WindowsServices` | MIT | Microsoft Corporation |
| `Microsoft.Data.Sqlite.Core` 10.0.16 | `Microsoft.Data.Sqlite` | MIT | Microsoft Corporation |
| `SQLitePCLRaw.lib.e_sqlite3` 2.1.13 (with the bundle, core and provider packages above) | `Microsoft.Data.Sqlite` | Apache-2.0 | SourceGear, LLC |

The full license texts of these components are distributed with their NuGet packages. Apache-2.0 requires a
component's NOTICE file to be reproduced when it has one. The Apache-2.0 packages above (`AWSSDK.*` and
`SQLitePCLRaw.*`) ship no NOTICE file in their NuGet packages (checked for the versions listed), so there is
none to reproduce. `AlliedBits.LicenseKeyLib` 1.0.0 ships this NOTICE file:

```text
AlliedBits.LicenseKeyLib
Copyright (c) Allied Bits Ltd.

This product includes software developed at Allied Bits Ltd.
```

### Container image

The server image (`src/KeysGateway.Server/Dockerfile`) is based on `mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled`.
It contains the .NET and ASP.NET Core runtimes (MIT) and a minimal set of Ubuntu 24.04 packages (each under its own
license; see the image's `/usr/share/doc` entries and Microsoft's notices for the .NET container images).

## Development-time and test-only components (not distributed)

- Analyzers: Microsoft.CodeAnalysis.NetAnalyzers, Roslynator, SonarAnalyzer.CSharp, StyleCop.Analyzers, Meziantou.Analyzer.
- Test framework: xUnit v3 (Apache-2.0).
- Test vectors: OASIS KMIP specifications and test cases, Copyright (c) OASIS Open, used unchanged under
  `tests/KeysGateway.Kmip.Tests/TestData/` (see the README there).

## Specifications

The KMIP tag, enumeration and mask tables in `src/KeysGateway.Kmip/Protocol/Generated/` are generated from the
normative tables of the OASIS KMIP 1.0–1.4, 2.0 and 2.1 specifications by `tools/specgen/gen_kmip_tables.py`.
No third-party KMIP or Vault implementation is used or incorporated.
