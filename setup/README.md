# Building the KeysGateway packages

`setup/build.ps1` publishes the server for each target, stages the result, writes a build manifest, signs the Windows
binaries and makes the packages. Full user documentation of the packages is in the guide; this file is for people who
build them.

## Prerequisites

- PowerShell 7.3 or later (`pwsh`). The scripts run on Windows and Linux.
- The .NET SDK named in `global.json` (a newer feature band or major version is accepted).
- Optional, Windows only: a code-signing command (see Signing).
- Optional: Docker, for the Linux container run test (`xcopy-test.ps1 -DockerContext <name>`) and for the Linux
  packages that later steps add.

## Running the build

```powershell
pwsh setup/build.ps1 -Targets all -Packages xcopy
```

| Parameter | Meaning |
| --- | --- |
| `-Targets` | `win-x64`, `win-arm64`, `linux-x64`, `linux-arm64` (comma separated), or `all`, `windows`, `linux`. Default `all`. |
| `-Packages` | `xcopy`, `windows`, `linux` (comma separated) or `all`. Default `xcopy`. `windows` and `linux` call `setup/Windows/make-setup-windows.ps1` and `setup/Linux/make-packages-linux.ps1`; until those exist the build stops with a "not implemented yet" error before it builds anything. |
| `-SkipPublish` | Reuse `artifacts/publish/<rid>` from an earlier run. |
| `-RequireSigning` | Fail when no signing command is configured. Without it that only skips signing (the build reports UNSIGNED). A configured command that fails always fails the build. |
| `-SkipSigning` | Do not sign (local builds). |
| `-LinuxBuild`, `-LinuxBuildHosts`, `-DockerContext` | Validated here and passed to the Linux packager: `container` or `remote`, the build host per architecture (`@{ x64 = 'user@host'; arm64 = 'user@host' }` or `'x64=user@host,arm64=user@host'`), and the Docker context for container builds. |
| `-VersionOverride` | Test only: builds with another version, to make a "newer" build for upgrade tests. Release builds always use `<Version>` in `Directory.Build.props`. |
| `-ArtifactsDir` | Output directory. Default `artifacts` in the repository root (not committed). |

The build prints `BUILD FAILED: <reason>` and exits with code 1 on any error. A transcript is written to
`artifacts/logs/build-<timestamp>.log`.

## Outputs

```
artifacts/publish/<rid>/    raw publish output (self-contained, not single-file, not trimmed, no .pdb)
artifacts/stage/<rid>/      cleaned and signed stage; every package is made from it
artifacts/packages/         keysgateway-<version>-<rid>.zip (Windows) or .tar.gz (Linux), and SHA256SUMS;
                            emptied at the start of every build, so it holds exactly the packages of the last run
artifacts/logs/             build logs
```

The stage contains the binaries, `LICENSE.md`, `THIRD-PARTY-NOTICES.md`, `appsettings.example.json` and
`build-manifest.json` / `build-manifest.env` (version, runtime identifier, commit, dirty flag, signed flag, file count).
Key material and configuration (`*.pem`, `*.pfx`, `*.key`, `*.snk`, `*.env`, `appsettings.json`) must not be in a stage
or package; the build fails if one is. An unsigned Windows build ends with `BUILD SUCCEEDED (UNSIGNED)`.
Symbols (`*.pdb`), documentation XML, `web.config` and every `appsettings*.json` except the example are removed.

### The XCOPY package

`keysgateway-<version>-<rid>/` holds the stage's files, `config/appsettings.example.json`, `run.cmd` (Windows) or
`run.sh` (Linux), `README.txt`, `build-manifest.json` and empty `data/` and `logs/` folders (the server does not create
the data directory; the tar stores both as 0755, so restrict `data/` after unpacking). The launchers start the server with
`--contentRoot <package folder>/config`, so the folder works from any directory and relative paths in the
configuration resolve against `config/`. The package contains no `appsettings.json`: unpacking a newer version over
an installed one keeps the configuration and the data. The Linux `.tar.gz` stores directories and executables as
0755, other files as 0644, all owned by root (0/0).

## Signing

`setup/sign.ps1 -Files <paths> [-Require]` signs with a command that is not part of this repository. The command is
named by the environment variable `KEYSGATEWAY_SIGN_PE_CMD` (default `C:\Tools\sign_pe.cmd`) and is called once per
file with the file path as its only argument; its output is discarded and only its exit code counts. Each file gets
five attempts and counts as signed only when the signature is valid, the signer has `O=Allied Bits Ltd.` and there is
a timestamp. The script never handles passwords. `KeysGateway*.dll` and `KeysGateway.Server.exe` in the Windows
stages are signed. Without a signing command signing is skipped with a message (an error with `-Require`).
`pwsh setup/sign.ps1 -SelfTest` tests the retry and verification logic with a stand-in command.

## Tests

```powershell
pwsh setup/test/xcopy-test.ps1 [-DockerContext <name>] [-SkipUpgrade]
```

Run the build first. The test checks package names, `SHA256SUMS`, excluded files, tar modes and the manifest version
for all four packages, then runs the package of the host runtime identifier (configuration with `config init`,
`/health/live`, a token and the Vault API, stop, upgrade over the first extraction with a second build made with
`-VersionOverride`). With `-DockerContext` it also runs the Linux package in an `ubuntu:24.04` container on that
context and probes the health endpoint from inside the container.

## Installer translations

The installers have their own message set in `setup/Localization/`: `SetupMessages.arb` (English, the reference, with
`@key` metadata that declares the `{Name}` placeholders) and `SetupMessages_<lang>.arb` (one per language, plain
key and text). Keys start with `Win` (Inno Setup), `Sh` (shell scripts) or `Common` (both). The module
`SetupMessages.psm1` checks the files and converts them at build time into `artifacts/obj/localization/`
(`Export-InnoMessages`: `SetupMessages_<lang>.isl` and `Languages.iss`; `Export-ShellMessages`: `messages/<lang>.msg`).
`build.ps1` runs `Test-SetupMessages` first whenever a `windows` or `linux` package is requested.

To add a language: copy `SetupMessages_de.arb` to `SetupMessages_<lang>.arb` (`ll` or `ll_CC`, for example `fr` or
`pt_BR`), set `@@locale` to the same code and translate the texts with the same placeholders; a key you leave out falls
back to English (a warning). For the Windows installer add the language code and the message file of Inno Setup to the
`InnoLanguageFiles` table in `SetupMessages.psm1` (the build fails for a language without an entry). Texts are UTF-8;
shell-visible texts (`Sh*`, `Common*`) must not contain a backslash. `pwsh setup/test/localization-test.ps1` tests the
tooling (it also compiles a small script with Inno Setup when `ISCC.exe` is present). The German texts still need a
review by a native speaker.

## Adding the platform packagers

The Windows and Linux packagers are separate scripts that `build.ps1` calls when requested and when they exist:

- `setup/Windows/make-setup-windows.ps1 -StageRoot <dir> -Rids <win rids> -Version <v> -PackagesDir <dir> -ArtifactsDir <dir>`
- `setup/Linux/make-packages-linux.ps1 -StageRoot <dir> -Rids <linux rids> -Version <v> -PackagesDir <dir> -ArtifactsDir <dir> -LinuxBuild <container|remote> [-LinuxBuildHosts <hashtable>] [-DockerContext <name>]`

`<StageRoot>/<rid>` is the stage of each runtime identifier. `SHA256SUMS` is rewritten afterwards over everything in
the packages directory.
