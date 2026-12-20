# Building the packages

This page is for people who build the release packages themselves. Most users download them
([Installation](installation.md)). The parameter tables, the layout of each package and the test scripts are in
[`setup/README.md`](../../setup/README.md); this page gives the overview and does not repeat them.

## What the build makes

`setup/build.ps1` publishes the server for each target, stages the result, writes a build manifest, signs the Windows
binaries and makes the packages:

| Package | Made by | Needs |
|---|---|---|
| XCOPY (`.zip`, `.tar.gz`) | `-Packages xcopy` (the default) | the .NET SDK |
| Windows installer (`setup.exe`) | `-Packages windows` | Inno Setup 6.3 or later |
| Linux `.deb` and `.rpm`, and the installer bundle | `-Packages linux` | Docker, or SSH access to a Linux build host per architecture |

Targets (runtime identifiers) are `win-x64`, `win-arm64`, `linux-x64` and `linux-arm64`. Every package is
self-contained, not single-file and not trimmed (except the license checker, see below), built with `-c Release`, and holds no `.pdb` files. The version comes
from `<Version>` in `Directory.Build.props` only.

Package restores are locked: each project has a `packages.lock.json` with the exact version and content hash of every
package. The packages, CI and the container image restore in locked mode and stop if anything differs. After changing a
package reference, run `dotnet restore KeysGateway.slnx --force-evaluate` and commit the changed lock files.

The lock files do not cover the runtime and apphost packs of a self-contained build (`Microsoft.NETCore.App.Runtime.<rid>`,
`Microsoft.AspNetCore.App.Runtime.<rid>`, `Microsoft.NETCore.App.Host.<rid>`): the SDK chooses them, not a package
reference, and locked mode cannot pin them. Their version is the runtime that the installed SDK names, so it follows the
SDK from `global.json` (with its roll-forward to a newer feature band or patch); NuGet downloads the packs from nuget.org
and checks their signatures, or takes them from the SDK's own `packs` folder. The build manifest of each package records
them under `runtimePacks`: name, version, source (`nuget` or `sdk`) and, for a download, the SHA-512 that NuGet
recorded for the package, next to the SDK and runtime versions. Compare two builds through these values.

## Prerequisites

- PowerShell 7.3 or later (`pwsh`). The scripts run on Windows and on Linux.
- The .NET SDK named in `global.json` (a newer feature band or patch of the same major version is accepted).
- For the Windows installer: Inno Setup 6.3 or later. The build looks for `ISCC.exe` in `-InnoSetupPath`,
  `KEYSGATEWAY_ISCC`, the registered installation and Program Files, in that order, and refuses one that other local
  accounts can change.
- For the Linux packages: Docker (the packages are made in a container image the build creates on first use; the
  Docker context may be a remote engine), or OpenSSH with key authentication to a build host per architecture.
- Optional: a signing command (see [Signing](#signing)).

## Running the build

```powershell
pwsh setup/build.ps1 -Targets all -Packages all
```

The build prints `BUILD FAILED: <reason>` and exits with code 1 on any error. Without a signing command it ends with
`BUILD SUCCEEDED (UNSIGNED)`. Add `-RequireSigning` for a release build, so that a missing signing command is an
error. The parameters (`-Targets`, `-Packages`, `-SkipPublish`, `-LinuxBuild`, `-DockerContext`, ...) are in
[`setup/README.md`](../../setup/README.md#running-the-build).

Outputs are in `artifacts/` (not committed):

| Directory | Contents |
|---|---|
| `artifacts/publish/<rid>/` | the raw publish output |
| `artifacts/stage/<rid>/` | the cleaned and signed stage that every package is made from |
| `artifacts/packages/` | the packages and `SHA256SUMS`, emptied at the start of every build |
| `artifacts/logs/` | the build logs |

Key material and configuration (`*.pem`, `*.pfx`, `*.p12`, `*.key`, `*.env`, `appsettings.json`), the license key
generator library (`AlliedBits.LicenseKeyLib.Generation*`) and test signing material (`testsigner*`) must not be in a
stage, a package or the Linux installer bundle; the build fails if one is. The server trusts only the production root
of the license keys, which is compiled in.

## Release date and the license checker

**Release date.** The license check compares the limits of a key (the major versions it covers, the date up to which
updates are included) with the release date of the build, which is compiled in. The date is the UTC date of the HEAD
commit of the checkout that you build. `setup/build.ps1` takes it once and passes it as
`-p:KeysGatewayReleaseDate=<yyyy-MM-dd>` to every publish, so that the server and the license checker of a build agree,
and records it in the build manifest (`releaseDate`). The major version that the check uses is the first part of `<Version>` in `Directory.Build.props`. A plain `dotnet build` or `dotnet publish` applies the same rule
(`src/KeysGateway.Licensing/ReleaseDate.targets`); you can give the property yourself to build from an archive without
`.git`. When neither the property nor git is available, the build fails with an error: it never uses today's date. To
see the date that a build of this checkout gets:

```sh
TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%d
```

The container image takes the date as the build argument `RELEASE_DATE`, because its build context has no `.git`
([Deployment](deployment.md#container-image)); the build fails without it.

**The license checker.** `KeysGateway.LicenseCheck` is the small program that the installers run before they install
anything, to check a key against the build being installed. `build.ps1` publishes it for every target (`win-x64`,
`win-arm64`, `linux-x64`, `linux-arm64`) from the same checkout, version and release date as the server: self-contained,
single-file and trimmed (a trim warning fails the build). It is bundled in the Windows installer and in the Linux
installer bundle, signed with the other Windows programs in a signing build, and not part of the XCOPY packages, the
Linux packages or the container image: the server has `license check` for that.

## Signing

| What | How | Key |
|---|---|---|
| Windows programs, `setup.exe` and the uninstaller | Authenticode, through `setup/sign.ps1`, which calls a command you provide (`KEYSGATEWAY_SIGN_PE_CMD`, default `C:\Tools\sign_pe.cmd`; a variable that names a missing file is an error) once per file | a code-signing certificate, usually on a hardware token |
| Linux `.rpm` | signed in place (`rpmsign`) | the OpenPGP release key |
| Linux `.deb` | a detached `<file>.asc` signature next to the file | the OpenPGP release key |
| `SHA256SUMS` (over every package, including the Windows ones and the Linux installer bundles) | a detached `SHA256SUMS.asc`, made after all packages exist | the OpenPGP release key |

The signing commands are not part of this repository, and the scripts never handle passwords. `sign.ps1` accepts a
file only when its signature is valid, the signer is the expected organization and there is a timestamp. The Linux
command is named by `KEYSGATEWAY_SIGN_LINUX_CMD`; the build verifies every signature on the builder against the public
release key `setup/keys/keysgateway-release.asc` before the files go to `artifacts/packages/`
(`KEYSGATEWAY_SIGN_LINUX_KEY` names another public key, only for a test with a throwaway key; it is refused with `-RequireSigning`). The installer bundles are not
signed one by one: `SHA256SUMS.asc` covers them.

A build that signs (with `-RequireSigning`, or whenever a signing command is configured and `-SkipSigning` is not
given) checks the machine and the checkout first and stops before building anything when a check fails:

- No other local account (anyone but SYSTEM, Administrators, TrustedInstaller and the release user) can write to a
  folder on `PATH` (the signing command calls `signtool` by name), or change the signing commands or the programs the
  build runs (`dotnet`, `git`, `docker`, `ssh`, `scp`, `pwsh`, bsdtar, Inno Setup, and the whole folder of `dotnet` and
  of a Git for Windows or MSYS2 installation they come from); the build runs those programs by
  their full paths.
- Every file and folder in the checkout and the artifacts folder belongs to SYSTEM, Administrators, TrustedInstaller or
  the release user and gives nobody else write access (checked again before each signing step).
- The checkout is clean, holds no ignored files that the build could read (the `bin` and `obj` folders under `src/`
  and `tests/` are deleted first), HEAD carries the tag `v<version>`, and the tag `v<version>` on the remote `origin`
  points at HEAD too. `-SkipPublish` is refused.

To test the signing set-up from a checkout that is not a published release tag, skip the checkout checks with
`KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING` and leave out `-RequireSigning` (the variable is refused with it):

```powershell
$env:KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING = '1'; pwsh setup/build.ps1 -Targets windows -Packages xcopy,windows
```

Details, and how to set up the signing machine, are in
[`setup/README.md`](../../setup/README.md#signing).

| OpenPGP key | Fingerprint |
|---|---|
| KeysGateway release signing key, `Allied Bits Ltd. (KeysGateway release signing) <info@alliedbits.com>` (`setup/keys/keysgateway-release.asc`) | `4E78F7F6E8E8E007EA759C5052DCEAAFB007635F` |
| Allied Bits master key, `Allied Bits Ltd. <info@alliedbits.com>`, certifies the release key (`setup/keys/allied-bits-master.asc`) | `BF632A6C09720E18D8E009B567D0FEEFFDEB44E4` |

See [Verifying a download](security.md#verifying-a-download) for the checks a user makes.

## Continuous integration

The workflows have not run on GitHub yet.

`.github/workflows/ci.yml` builds and tests on every push and pull request, including the translation test, the
signing self-test and the XCOPY packages.

`.github/workflows/release.yml` runs for a release tag. It also builds the Windows installers and the Linux packages
(x64 and arm64), and runs the installer script tests and the Linux package tests in systemd containers. These packages
are **unsigned** and are kept only as workflow artifacts (`packages-windows`, `packages-linux-x64`,
`packages-linux-arm64`); they are never attached to the release. The signing command needs a hardware token, so the
signed packages come from the release machine (`setup/build.ps1 -RequireSigning`) and are uploaded to the release by
hand, with `SHA256SUMS` and its signature.

## Tests

| Test | What it checks |
|---|---|
| `setup/test/xcopy-test.ps1` | the XCOPY packages (names, checksums, modes, excluded files) and a run of the host's package, including an upgrade |
| `setup/test/windows-installer-test.ps1` | the helper script's unit tests; run elevated, also an install, upgrade, repair and uninstall of the real service |
| `setup/test/run-linux-tests.ps1` | the Linux packages and scripts in systemd containers on several distributions |
| `setup/test/localization-test.ps1` | the translation tooling for the installers |
| `setup/test/build-trust-test.ps1` | the checks of a build that signs (open folders, `PATH`, the checkout and the published tag) |

How to run them is described in [`setup/README.md`](../../setup/README.md#tests).
