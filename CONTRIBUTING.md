# Contributing to KeysGateway

Thank you for your interest in KeysGateway.

## Contributor License Agreement

KeysGateway is dual-licensed: free for noncommercial use and evaluation, and under a commercial license from
Allied Bits Ltd. for everything else (see [LICENSE.md](LICENSE.md)). To keep that possible, every contribution
must be covered by a Contributor License Agreement (CLA):

- **Individual CLA** for contributions you make on your own behalf.
- **Corporate CLA** for contributions made by employees on behalf of their employer.

Under the CLA you keep the copyright in your contribution and grant Allied Bits Ltd. a perpetual, worldwide,
irrevocable copyright and patent license, including the right to sublicense and relicense the contribution
under other terms, including commercial terms. A `Signed-off-by` line (Developer Certificate of Origin) alone is
not sufficient, because it grants no relicensing right.

**Status:** the CLA texts are being prepared and reviewed by counsel. Pull requests cannot be merged until the
CLA is published and signed. When the public repository is created, an automated CLA check will run on every
pull request.

## Ground rules

- **No third-party code.** Do not copy code from other KMIP, Vault, or cloud-SDK implementations.
  Contributions must be your own work.
- **No new runtime dependencies** without prior agreement with the maintainers. Runtime code may use only the
  .NET base class library, the approved Microsoft.Extensions and ASP.NET Core packages, the official AWS and
  Azure SDK packages, and the approved storage providers listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
- **No secrets in logs, exceptions, tests, or test output.** Never log or print key material, secret values,
  tokens, or credentials. Configuration examples use placeholders.
- **No fabricated success.** Unsupported protocol features must return the protocol's proper error.
- **Tests and documentation** accompany every change. Security-relevant behaviour needs negative tests.

## Building and testing

Requirements: a .NET SDK that can build `net10.0` (the .NET 10 or later SDK).

```powershell
dotnet build KeysGateway.slnx
```

```powershell
dotnet test --solution KeysGateway.slnx
```

Cloud integration tests are opt-in and need your own test accounts; they are skipped otherwise.
