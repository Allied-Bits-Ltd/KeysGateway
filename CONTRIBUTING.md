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

**How signing works:** the CLA Assistant check runs on every pull request. The first time you open one, the
check fails and the bot comments with a link to the agreement; sign it there with your GitHub account, and the
check passes for this and every later pull request. If you contribute on behalf of your employer, say so in the
pull request: the maintainers arrange the Corporate CLA with your employer, and you also sign the Individual CLA
through the check. Pull requests are merged only with the check passing.

You can read and sign the Individual CLA in advance at <https://cla.alliedbits.com/Allied-Bits-Ltd/KeysGateway>,
on the CLA Assistant instance that Allied Bits runs for this repository. The check appears on pull requests as
`license/cla`.

## Reporting security problems

Do not open a public issue or pull request for a vulnerability. Follow [SECURITY.md](SECURITY.md).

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

Cloud integration tests are opt-in and need your own test accounts; they are skipped otherwise. The AWS and Azure
backends can also be tested against local emulators in Docker; see
[interop/emulators/README.md](interop/emulators/README.md). CI runs the build and tests on Linux and Windows, and
the emulator tests on Linux.

Record user-visible changes in [CHANGELOG.md](CHANGELOG.md) under `Unreleased`.
