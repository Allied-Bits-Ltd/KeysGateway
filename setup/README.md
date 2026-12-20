# Building the KeysGateway packages

`setup/build.ps1` publishes the server for each target, stages the result, writes a build manifest, signs the Windows
binaries and makes the packages. Full user documentation of the packages is in the guide; this file is for people who
build them.

## Prerequisites

- PowerShell 7.3 or later (`pwsh`). The scripts run on Windows and Linux.
- The .NET SDK named in `global.json` (a newer feature band or patch of the same major version is accepted).
- Optional, Windows only: a code-signing command (see Signing).
- For `-Packages windows`: Inno Setup 6.3 or later (`ISCC.exe`; see The Windows installer).
- Optional: Docker, for the Linux container run test and the server image build test (`xcopy-test.ps1 -DockerContext
  <name>`) and for the Linux packages built in a container (see The Linux packages).
- For `-Packages linux -LinuxBuild remote`: OpenSSH (`ssh`, `scp`) with key authentication to the build hosts.
- For `-Packages linux`: bsdtar (libarchive) with xz support, to check the packages the builder returns (both packages
  are compressed with xz). On Windows that is `tar.exe` of current Windows 11 versions. Older Windows versions ship
  bsdtar 3.5.2 without xz support (`tar --version` does not list `liblzma`), and the build then stops with a message
  that says so. There, install a bsdtar with xz support, for example from MSYS2 (`pacman -S libarchive`), and name it
  with the environment variable `KEYSGATEWAY_BSDTAR` (its full path, such as `C:\msys64\usr\bin\bsdtar.exe`; then no
  other bsdtar is tried). Do not put MSYS2's `usr\bin` on `PATH`: it also holds `gpg`, `ssh`, `scp` and `tar`, which
  the signing commands and the build would then find first. For a signing build, the MSYS2 installation must be one
  that only administrators can change (the whole installation is checked). Elsewhere: `libarchive-tools` (Debian,
  Ubuntu) or `bsdtar` (Fedora, RHEL), found on `PATH`, or named with `KEYSGATEWAY_BSDTAR`.

## Running the build

```powershell
pwsh setup/build.ps1 -Targets all -Packages xcopy
```

| Parameter | Meaning |
| --- | --- |
| `-Targets` | `win-x64`, `win-arm64`, `linux-x64`, `linux-arm64` (comma separated), or `all`, `windows`, `linux`. Default `all`. |
| `-Packages` | `xcopy`, `windows`, `linux` (comma separated) or `all`. Default `xcopy`. `windows` makes the Inno Setup installers (`setup/Windows/make-setup-windows.ps1`); `linux` makes the `.deb` and `.rpm` packages (`setup/Linux/make-packages-linux.ps1`). |
| `-SkipPublish` | Reuse `artifacts/publish/<rid>` from an earlier run. |
| `-RequireSigning` | Fail when no signing command is configured (the Windows one, and with `-Packages linux` also the Linux one). Without it that only skips signing (the build reports UNSIGNED). A configured command that fails always fails the build. A build that signs refuses to start unless the machine and the checkout pass the release checks (see Signing); `KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING` is refused with this switch. |
| `-SkipSigning` | Do not sign (local builds). |
| `-LinuxBuild`, `-LinuxBuildHosts`, `-DockerContext` | Validated here and passed to the Linux packager: `container` or `remote`, the build host per architecture (`@{ x64 = 'user@host'; arm64 = 'user@host' }` or `'x64=user@host,arm64=user@host'`), and the Docker context for container builds. |
| `-VersionOverride` | Test only: builds with another version, to make a "newer" build for upgrade tests. Refused in a build that signs (add `-SkipSigning`): a signed build always has `<Version>` in `Directory.Build.props`. |
| `-ArtifactsDir` | Output directory. Default `artifacts` in the repository root (not committed). |
| `-InnoSetupPath` | Inno Setup's folder or `ISCC.exe`. Default: `KEYSGATEWAY_ISCC`, then the registered Inno Setup 6 installation, then Program Files. |

The build prints `BUILD FAILED: <reason>` and exits with code 1 on any error. A transcript is written to
`artifacts/logs/build-<timestamp>.log`.

## Outputs

```
artifacts/publish/<rid>/    raw publish output (self-contained, not single-file, not trimmed, no .pdb)
artifacts/stage/<rid>/      cleaned and signed stage; every package is made from it
artifacts/work/licensecheck/<rid>/
                            the license checker that the installers run before they install: KeysGateway.LicenseCheck.exe
                            (Windows, signed with the stage) or KeysGateway.LicenseCheck (Linux), one trimmed
                            self-contained file; not part of the stage, the XCOPY package or the server image
artifacts/packages/         keysgateway-<version>-<rid>.zip (Windows) or .tar.gz (Linux), the installers
                            (setup.exe, .deb, .rpm, the Linux installer .tar.gz) requested, and SHA256SUMS; emptied at the start of every build, so it holds exactly the packages of the last run
artifacts/logs/             build logs
```

The stage contains the binaries, `LICENSE.md` (the PolyForm Noncommercial and Free Trial licenses), the two commercial
licenses `LICENSE-Commercial-Internal-Server.md` and `LICENSE-Commercial-Public-Server.md` (all three from the repository's
root), `THIRD-PARTY-NOTICES.md`, `appsettings.example.json`, the user guide in
`docs/` and `build-manifest.json` / `build-manifest.env` (version, release date, runtime identifier, commit, dirty flag, signed flag,
SDK version, bundled .NET runtime version, file count; the JSON also lists the runtime and apphost packs under
`runtimePacks`, which the lock files do not cover: name, version, `nuget` or `sdk`, and the SHA-512 NuGet recorded). The guide's links to files outside `docs/guide` become links to the repository at the release tag
`v<version>`, which is also where `README.txt`, the installers and the package descriptions point for the guide online.
Key material and configuration (`*.pem`, `*.pfx`, `*.p12`, `*.key`, `*.snk`, `*.env`, `appsettings.json`), the license
key generator library (`AlliedBits.LicenseKeyLib.Generation*`, used only by the tests) and test signing material
(`testsigner*`) must not be in a stage, a package or the Linux installer bundle; the build fails if one is. An unsigned Windows build ends with `BUILD SUCCEEDED (UNSIGNED)`.
Symbols (`*.pdb`), documentation XML, `web.config` and every `appsettings*.json` except the example are removed.

**Release date.** The license check compares a key's limits with the release date compiled into the build. The build
takes it once, from the checkout it builds: the UTC date of the HEAD commit (`git log -1 --format=%ct`), the same rule
that `src/KeysGateway.Licensing/ReleaseDate.targets` applies to a plain `dotnet build`. It passes it as
`-p:KeysGatewayReleaseDate=<yyyy-MM-dd>` to the server publish and to the license checker publish of every target, so
that the checker that an installer runs agrees with the server it installs, and records it in the build manifest
(`releaseDate`). Without git or a commit the build fails. The server image takes it as a build argument:
`docker build -f src/KeysGateway.Server/Dockerfile --build-arg RELEASE_DATE=$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%d) .`
(the build fails without it).

**License checker.** `KeysGateway.LicenseCheck` is published for every target into `work/licensecheck/<rid>/`: trimmed
(no trim warnings, 13 to 17 MB instead of 74 MB; `PublishTrimmed` is set in its project file, because as a publish
property it would reach `KeysGateway.Licensing` and break the locked restore of its lock file), single-file,
self-contained, with the version and release date of the build. A trim warning fails the build. With `-SkipPublish`
the checker of the earlier run is reused.

### The XCOPY package

`keysgateway-<version>-<rid>/` holds the stage's files, `config/appsettings.example.json`, `run.cmd` (Windows) or
`run.sh` (Linux), `README.txt`, `build-manifest.json` and empty `data/` and `logs/` folders (the server does not create
the data directory; the tar stores both as 0755, so restrict `data/` after unpacking). The launchers start the server with
`--contentRoot <package folder>/config`, so the folder works from any directory and relative paths in the
configuration resolve against `config/`. The package contains no `appsettings.json`: unpacking a newer version over
an installed one keeps the configuration and the data. The Linux `.tar.gz` stores directories and executables as
0755, other files as 0644, all owned by root (0/0).

### The Windows installer

`KeysGateway-<version>-<rid>-setup.exe` (one per architecture: `x64os`, `arm64`) is compiled from
`setup/Windows/KeysGateway.iss`. When `windows` is requested, `build.ps1` first finds `ISCC.exe` and checks that every
translated language has its Inno Setup message file (`Test-InnoLanguageFiles`). The translations and the four license
texts (`licenses/<type>.txt`: `noncommercial` and `trial`, cut out of `LICENSE.md` by `Export-KgLicenseTexts` with their
copyright and required notice, and `internal` and `public`, converted from the two commercial license files) are
generated into `artifacts/obj/windows-setup/`. The installer asks which license applies to the use (a custom page before
the license page) and puts the text of the chosen one on the license page; `/LICENSE=<noncommercial|trial|internal|public>`
chooses it in a silent installation, which refuses to run without it (exit code 7) unless an earlier installation
recorded one (`Inno Setup CodeFile: LicenseType` in its uninstall entry). Giving it counts as accepting the license. When the stage was signed, Inno Setup
signs `setup.exe` and the uninstaller through `setup/sign.ps1 -Require` (Sign Tool `kgsign`, defined on the ISCC command
line); an unsigned stage gives an unsigned installer. The `AppId` in the script never changes (upgrade detection).

**License key.** For Internal Server and Public Server, a "License key" page follows the license page: a memo without
word wrap for the pasted key (grouped, wrapped and single-line keys all work) and a "Load from file..." button (at most
64 KiB; UTF-8, ANSI and UTF-16 files). Next writes the text to `{tmp}\license-input.key` (Setup's own temporary
folder) and checks it with `KeysGateway.LicenseCheck.exe --key-file <file> --type internal|public`: the checker of
the same build (`make-setup-windows.ps1 -LicenseChecks`, defined as `LicenseCheckExe`), packed with `dontcopy` and
extracted to `{tmp}` once; `cmd.exe` redirects its output to `{tmp}\license-check.out`, so the command line holds
paths only, never the key. The setup log gets the outcome and the licensee, never the key text. A valid key's details
(licensee, type, seats, versions, term, evaluation, clock warning) appear on the Ready page; a refusal shows the reason
with three choices: "Enter another key" (stay), "Choose another license" (back to the license type page, page by page
through the license text) and "Cancel installation" (the wizard's usual cancel confirmation follows), as the
Abort/Retry/Ignore buttons of a task dialog, so that all three take translated labels (a Cancel button would keep the
Windows text); Esc or closing the dialog stays on the page. On an upgrade with an installed `config\license.key`
that is valid for the chosen type, the page offers "Keep the installed key" (default) or "Enter a new key"; an
installed key that does not cover the build must be replaced. Choosing noncommercial or trial while a
`config\license.key` exists asks whether to rename it to `license.key.old` (No stays on the license type page).
`kg-setup.ps1 -Action Configure -LicenseKeyFile <file>` stores the checked key as `config\license.key` (a new file,
so it inherits the folder's protected ACL; a different installed key is renamed to `license.key.old`, replacing an
older one; links at either name are refused), and `-RetireLicenseKey` renames it. Uninstalling keeps the key with the
configuration unless the configuration is purged.

The installer needs Windows 10 1809 / Server 2019 or later and administrator rights. It installs the binaries to
`C:\Program Files\KeysGateway` (selectable) and the helper `setup\kg-setup.ps1` (Windows PowerShell 5.1), which
creates the `KeysGateway` service (account `NT SERVICE\KeysGateway`, delayed automatic start, restart on failure,
service SID type unrestricted, and only the privileges `SeChangeNotifyPrivilege` and `SeCreateGlobalPrivilege`
(`sc.exe privs`; `SeImpersonatePrivilege` and the other default privileges of a service account are removed)),
restricts `C:\ProgramData\KeysGateway\config`, `...\logs` and the data directory (default
`C:\ProgramData\KeysGateway\data`) to SYSTEM, Administrators and the service, registers the Event Log source
`KeysGateway`, adds the firewall rule `KeysGateway` for the ports that listen beyond the loopback interface (Domain and
Private network profiles; Public too only with `/FIREWALLPUBLIC`, which an upgrade keeps), creates the
token pepper `config\secrets\token-pepper` and the configuration (never overwriting either), validates the
configuration and starts the service only when it is valid. Each step is logged to
`C:\ProgramData\KeysGateway\logs\setup.log`, which the helper opens once (after checking that it is not a link and
belongs to an administrator) and holds open, so it is never reopened by path. Removing the configuration and logs
(`/PURGECONFIG`) first ends every process that still runs as the service account `NT SERVICE\KeysGateway` (each
through a handle opened before the process's account is checked again, so that a process ID reused in the meantime
never ends another process), so that only
administrators can change the folders while they are deleted (if one cannot be ended, nothing is deleted, and the
uninstaller shows which folders it kept; a silent one writes it to its log), and deletes
links inside them as links, never what they point to. The configuration it writes sends the service's log to
`...\logs\keysgateway.log` (`Logging:File`) and its warnings to the Event Log source `KeysGateway` (`Logging:EventLog`);
both are described in [configuration.md](../docs/guide/configuration.md#loggingfile). An upgrade or repair (same `AppId` installed) skips the configuration
pages, keeps the configuration, the pepper and the start type, and starts the service again only if it was running.
For the Development (evaluation) backend the installer generates the development key into the service's registry
`Environment` value, which local users can read; the page warns that it is not for production keys. Uninstalling
deletes the service and with it that key, while the data directory is kept: a later installation generates a new key
and cannot open the evaluation data. `kg-setup.ps1 -Action Remove` logs this (never the key) and returns the message
`DevelopmentKeyRemoved`, which the uninstaller shows.

Silent use: `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LANG=<en|de> /LOG=<file> /LICENSE=<type> /DIR=<folder> /DATADIR=<folder>
/CONFIG=<appsettings.json> /PEPPERFILE=<file> /LICENSEKEYFILE=<file> /NOFIREWALL /FIREWALLPUBLIC /NOSTART`. `/CONFIG` and `/PEPPERFILE` are copied into the
configuration folder only when it has no `appsettings.json` or `token-pepper` yet. `/LICENSEKEYFILE` gives the license
key for `/LICENSE=internal` or `public`; it is copied to `{tmp}`, checked in `PrepareToInstall` before anything changes,
and stored as `config\license.key`. A silent installation with one of these types fails (exit code 7, the reason in the
log) without the switch, with a missing file or with a refused key; a silent upgrade without it keeps the installed key
and fails the same way when no key is installed or the installed one does not cover the build. A silent switch to
noncommercial or trial renames an installed key to `license.key.old` (logged). In an interactive installation the
switch fills the key page. A silent first installation without
`/CONFIG` installs no configuration (`config\appsettings.example.json` shows the settings) and does not start the
service. Uninstall: `unins000.exe /VERYSILENT [/PURGECONFIG]` removes the service, the firewall rule, the Event Log
source and the binaries; the configuration and logs are deleted only with `/PURGECONFIG` (interactively: a question,
default No); the data directory is never deleted. The uninstaller runs the installed `setup\kg-setup.ps1` (in the
installation folder, which only SYSTEM and administrators can change) before it deletes the files; it copies nothing
into a temporary folder. When the configuration and log folders are deleted, links in them are deleted themselves and
never followed, also when a folder is replaced by a link while it is being deleted.

Exit codes: Inno Setup's own (0 success, 1-8 errors, see its documentation; 7 also when setup refuses a folder before
copying any file, see below), **10: installed, but the service was not started** (no or an invalid configuration, or
the service did not start; see `setup.log`), and **11: the files were installed, but configuring failed** (service,
permissions, Event Log source or firewall rule; see `setup.log`, then run setup again). With `/NOSTART` a valid
installation returns 0.

Folder safety: before any file is copied, the helper (a copy run from setup's temporary folder, never the one in the
installation folder) protects the installation folder (SYSTEM and Administrators full control, Users and the service
read) and the configuration, log and data folders. On a first installation it refuses (exit code 7) folders that
already exist and contain links (junctions, symbolic links) or items owned by anyone other than SYSTEM, Administrators,
TrustedInstaller or the service, because any local user can create folders below ProgramData or a drive root. On a
first installation the installation folder must not exist, be empty, or hold `KeysGateway.Server.exe` (an earlier
installation); any other folder (for example `/DIR=C:\Tools`) is refused with the message `InstallDirNotEmpty` (exit
code 7) before its ACL is touched. `[InstallDelete]` (the old `*.dll`, `*.json`, `*.md` and programs) runs only on an
upgrade or repair, and only when the folder holds `KeysGateway.Server.exe`. The
data folder must not exist, be empty, or hold a database kept from an earlier installation; user profiles, the
Windows folder, Program Files and ProgramData folders other than `ProgramData\KeysGateway` are refused. A folder the
helper creates gets its ACL and owner (Administrators) when it is created, and must be owned by the helper's own
account, SYSTEM or Administrators; one that another account created between the check and the creation is refused,
because that account could still hold a handle that changes the ACL again. An existing folder is re-permissioned only
when its owner is SYSTEM, Administrators, TrustedInstaller, the service or the helper's account (a folder planted after
the check is refused, never taken over), and is read back afterwards: still a folder and not a link, owned by
Administrators, with exactly the new rules. After locking the folders the helper checks every item in them again and
refuses links and items of other owners. What these checks cannot see: a handle that another process opened before the lock keeps the access it was granted
when it was opened, until it is closed. Because folders and items of other owners are refused and the inherited
permissions grant no right to change permissions, no such handle can change an ACL; at most it keeps the read or
write access that the inherited ProgramData permissions gave it. On a computer where untrusted users log on, create
`ProgramData\KeysGateway` as an administrator, with SYSTEM and Administrators full control only, before installing. For a custom
installation or data folder, every existing parent below the drive root must be owned by SYSTEM, Administrators or
TrustedInstaller and must not let anybody else delete, rename, write into, re-permission or take it over (otherwise
that user could rename the parent away and put their own folder in its place); missing parents are created with
SYSTEM and Administrators full control and Users read. A folder directly below `C:\` that an administrator created
usually fails this check (it inherits the drive root's "Authenticated Users: modify"); use the defaults or remove that
permission. setup.log is written only into a log folder that is not a link and is owned by an administrator. Purging
never follows a link.

Upgrade and repair: they keep the configuration, the pepper, the data and the start type, but reset the service
account (`NT SERVICE\KeysGateway`), the service SID type, the failure actions and the folder ACLs to the values above;
changes an administrator made to those are lost. A repair after the service was deleted by hand creates it again
(stopped, because it was not running before) and, for an evaluation configuration, generates a new development key,
so existing evaluation data does not open any more.

### The Linux packages

`keysgateway_<version>-1_<amd64|arm64>.deb` and `keysgateway-<version>-1.<x86_64|aarch64>.rpm` (a version suffix
becomes a tilde: `1.2.0-rc.1` gives `1.2.0~rc.1`, so that a pre-release sorts before the release). They need glibc,
libstdc++, libgcc, OpenSSL 3 or 1.1 and zlib (deb `Depends: libc6, libgcc-s1, libstdc++6, libssl3t64 | libssl3 |
libssl1.1, zlib1g`; rpm `Requires: glibc, libgcc, libstdc++, openssl-libs, zlib` and `Requires(pre): shadow-utils`, no
automatic dependencies; RHEL-family names, SUSE is not supported) and systemd 248 or later (`LoadCredential=` with
`%d`): for example Debian 12, Ubuntu 22.04, RHEL 9 or later. `install.sh` checks the systemd version (exit code 1 when
it is older); the packages themselves do not, so installed directly on an older systemd the unit fails to start.

| Path | Contents |
| --- | --- |
| `/opt/keysgateway/` | the stage (binaries and `build-manifest.json`), root 0755/0644 |
| `/usr/bin/keysgateway` | wrapper for the command line, see below |
| `/usr/lib/systemd/system/keysgateway.service` | the unit (`Type=notify`, user `keysgateway`, pepper through `LoadCredential=`, hardening) |
| `/usr/share/doc/keysgateway/` | `LICENSE.md`, `LICENSE-Commercial-Internal-Server.md`, `LICENSE-Commercial-Public-Server.md`, `THIRD-PARTY-NOTICES.md`, `appsettings.example.json`, `copyright` (deb: `changelog.Debian.gz`), the user guide in `guide/` |
| `/usr/share/keysgateway/messages/` | the installer messages (`<lang>.msg`) for `install.sh` |

The maintainer scripts create the system user and group `keysgateway` and the directories `/etc/keysgateway`
(root:keysgateway 0750), `/etc/keysgateway/secrets` (root 0700), `/etc/keysgateway/certs` (root:keysgateway 0750)
and `/var/lib/keysgateway` (keysgateway 0700); on a first installation they also correct the owner and mode of
existing ones. A first installation enables the service but does not start it (there is no configuration yet) and
prints the manual steps (`keysgateway pepper create --out /etc/keysgateway/secrets/token-pepper`, `keysgateway config
init --out /etc/keysgateway/appsettings.json ...`, `keysgateway config validate`, `systemctl start keysgateway`) with
`install.sh` as the recommended way; an
upgrade restarts it only if it is running (`try-restart`), so a stopped or disabled service stays so; removal stops and
disables it. Nothing under `/etc/keysgateway` or `/var/lib/keysgateway` belongs to the package: upgrades never touch
them and removal or purge keeps them (and prints where they are), as well as the user and the data-directory drop-in
`/etc/systemd/system/keysgateway.service.d/data-dir.conf`.

The unit does not start (an assertion failure, no restart loop) while `/etc/keysgateway/appsettings.json` or
`/etc/keysgateway/secrets/token-pepper` is missing, so the packaged service always needs an `appsettings.json` (a
configuration only from environment variables, as in a container, is not possible with this unit); exit codes 1
(invalid configuration) and 243 (the credential could not be loaded) are not restarted; `TimeoutStartSec=180`
covers the backend checks at start-up. With the empty `CapabilityBoundingSet=` the service cannot listen on ports
below 1024; `RestrictAddressFamilies=` allows only AF_INET, AF_INET6 and AF_UNIX (name resolution works without
AF_NETLINK; the package tests check it).

`keysgateway` adds `--contentRoot /etc/keysgateway` (after the user's arguments, because the server recognizes a
command by its first words). The server itself and `admin ...` (which open the data) and `config validate` (offline,
but it must check what the service user can read), run by root, run as the service user through `systemd-run --wait --collect` (`--pty` on a terminal; otherwise
systemd writes the output into two files of a private directory under `/run`, printed when the command ends, because
SELinux may refuse the `--pipe` file-descriptor passing; the exit code is passed through) with `User=keysgateway`, `UMask=0077`, working directory
`/var/lib/keysgateway` and, when it exists, the token pepper as the credential `token-pepper` (both pepper settings
point at it), so that files they create belong to the service. Without systemd they are refused for root (run them as
the keysgateway user). The transient unit gets the development keys of an evaluation configuration
(`EnvironmentFile=-/etc/keysgateway/secrets/development.env`, the file `install.sh` writes), but not the rest of the
service's environment (for example an `Environment=` in a drop-in). Cloud credentials for `admin` commands therefore
should not live only in `Environment=` lines: use the machine's own identity (an EC2 instance profile, an Azure
managed identity), or the AWS shared files in the service user's home directory
(`/var/lib/keysgateway/.aws/credentials` and `config`, owner keysgateway, 0600), which the service and the
`systemd-run` units both read (systemd sets `HOME` from the user's entry), or a certificate file named in the
configuration (Azure client certificate). Variables that exist only in a drop-in can be given to one command with
`systemd-run --wait --pty -p User=keysgateway -p EnvironmentFile=<file> /opt/keysgateway/KeysGateway.Server <command>
--contentRoot /etc/keysgateway`. Run by another user, these commands run as that user without the pepper. `token
create` and `kmip-credential create <user>` run as root get `--pepper-file /etc/keysgateway/secrets/token-pepper`
when no pepper is named; `pepper create`, `config init` and `config help` are passed through unchanged, except that
a configuration that root writes with `config init` into `/etc/keysgateway` (`--out`, also with `--force`) gets
`root:keysgateway` 0640 afterwards (as `install.sh` gives it), so that the service can read it; a pepper written by
`pepper create --out` stays root 0600, which is right for `LoadCredential=`.

#### install.sh and uninstall.sh

`keysgateway-<version>-linux-<x64|arm64>-installer.tar.gz` holds `install.sh`, `uninstall.sh`, `lib/messages.sh`,
`lib/log.sh`, `messages/<lang>.msg`, `licenses/<type>.txt`, the `.deb` and the `.rpm` of the architecture (with their
`.asc` signatures when signed), `bin/keysgateway-license-check` (the license checker `KeysGateway.LicenseCheck` of the
same build, 0755; `make-packages-linux.ps1 -LicenseChecks`, written by `New-KgInstallerBundle` in `PayloadCheck.psm1`)
and `SHA256SUMS` over the two packages and the checker. The bundle's own `SHA256SUMS` only protects the packages and
the checker against a damaged download of the bundle, not the scripts: first check the tarball against the release `SHA256SUMS`
(and that file against its signature `SHA256SUMS.asc` with the release key), then unpack it in a directory that only
root can write to (for example `sudo install -d -m 0700 /root/keysgateway-installer` and `sudo tar -xzf ... -C
/root/keysgateway-installer`), because root runs the scripts from there. Then run the scripts as root (bash 4 or
later, systemd):

```
sudo ./install.sh [--silent] [--license <type>] [--license-key-file <file|->] [--lang <ll[_CC]>] [--data-dir <dir>] [--config <file>] [--pepper-file <file>] [--no-start] [--no-deps] [--upgrade]
sudo ./uninstall.sh [--silent] [--purge-config] [--lang <ll[_CC]>]
```

`install.sh` needs apt with dpkg (Debian, Ubuntu) or dnf/yum with rpm (RHEL and derivatives; SUSE and zypper are not
supported: use the XCOPY package) and a machine type that matches the bundle; it checks the package against
`SHA256SUMS` and installs it with the package manager (`apt-get install ./<deb>` or `dnf install ./<rpm>`, so
missing dependencies come from the configured repositories; `--no-deps` uses `dpkg -i` or `rpm -U` and names the
missing packages when that fails; the same version again is a reinstallation; an older version than the installed
one is refused, as downgrades are not supported). Before that, the script asks which license applies to the use (a
numbered choice of the same four licenses as the Windows installer), shows the text (`licenses/<type>.txt` of the bundle,
through `$PAGER`, `less` or `more` on a terminal) and asks for its acceptance; `--license <noncommercial|trial|internal|public>`
chooses it without a question and counts as accepting it, and `--silent` and `--upgrade` need it (exit code 2 without it).

The Internal Server and Public Server licenses need a license key, which is checked before anything is installed by
`bin/keysgateway-license-check --key-file <file> --type internal|public` (the checker of this build, verified against
`SHA256SUMS`; its exit code and `key=value` output are the contract of `KeysGateway.LicenseCheck`). The checker's .NET
cryptography needs OpenSSL, which the package depends on but which is not installed yet: when `ldconfig -p` lists
neither `libssl.so.3` nor `libssl.so.1.1`, the script installs `libssl3t64`, `libssl3` or `libssl1.1` (the first that
`apt-cache` knows) or `openssl-libs` (dnf, yum) first; `--no-deps` stops with a message naming the package. On a
terminal: an installed `/etc/keysgateway/license.key` that covers this build may be kept (the default); otherwise a menu
offers the path of a key file, pasting the key (read line by line until an empty line or Ctrl-D, so wrapped and grouped
keys of any length work), back to the license choice, or cancel. A refused key prints the translated reason and offers
another key, back to the license choice, or cancel (exit code 1, nothing changed); a checker that cannot run (an exit
code outside its contract) is reported as such, never as a refused key. `--license-key-file <file>` (or `-` for standard
input) gives the key instead; `--silent` needs it for a first installation (exit code 2 without it), and a refused key
stops the script (exit code 1). With `--silent` or `--upgrade` and no `--license-key-file`, an installed key is checked
and must cover the new build, or the script stops (exit code 1) before the package changes. The key input goes only
into a private `mktemp -d` directory (made under umask 077, removed when the script exits); never into a command line
or the install log, which records the outcome, the licensee and the input's length. After the package is installed,
the key is stored as `/etc/keysgateway/license.key` (`install -o root -g keysgateway -m 0640`; a link or a non-regular
file at `license.key` or `license.key.old` is refused before anything is installed); a different installed key is
renamed to `license.key.old` (an older one is replaced), the same key is kept as it is. Choosing the noncommercial or
trial license while a key is installed asks whether to rename it to `license.key.old` (no returns to the license
choice); `--silent` and `--upgrade` rename it and log it. The gateway notices the changed key file and checks it again.

What happens next depends on `/etc/keysgateway/appsettings.json`:

- It does not exist (a first installation): without `--silent` the script asks the questions of the Windows
  installer (data directory, endpoints and ports, key backend and its settings, the single-copy confirmation for the
  local backends, certificates, whether to copy them into `/etc/keysgateway/certs` as root:keysgateway 0640, whether
  to start the service) before it installs anything, and writes the configuration with `keysgateway config init`;
  `--config <file>` copies a configuration instead. The token pepper is `--pepper-file` (copied, root 0600) or a new
  one from `pepper create`; an existing pepper is kept. `appsettings.json` becomes root:keysgateway 0640. A data
  directory other than `/var/lib/keysgateway` (`--data-dir` or the answer) must be an absolute path outside the
  system directories, `/home`, `/root` and `/tmp`, every existing parent must belong to root and be writable by no one
  else, and an existing directory must be empty or hold only KeysGateway databases; it is created as keysgateway 0700
  and the drop-in `/etc/systemd/system/keysgateway.service.d/data-dir.conf` (`ReadWritePaths=`) is written (a
  `data-dir.conf` left from an earlier installation is replaced, or removed when the default directory is chosen).
  Trailing slashes are removed first. For the
  Development (evaluation) backend a random development key is written to `/etc/keysgateway/secrets/development.env`
  (root 0600, never on a command line or in the log) and the drop-in `development-key.conf`
  (`EnvironmentFile=-/etc/keysgateway/secrets/development.env`) gives it to the service, with a warning that this
  backend is not for production keys. A `--pepper-file` that other users can read gets a warning to delete it after
  the installation; certificate files under `/root`, `/home`, `/tmp` or `/var/tmp` (hidden from the service by
  `ProtectHome=` and `PrivateTmp=`) or not readable by the user keysgateway get a warning (the service would not
  start). The configuration is then checked offline (`config validate` as root with the
  pepper file; the problems also go to the journal as `keysgateway-install`) and the service is enabled and started
  unless `--no-start` was given or the answer was no. `--silent` without `--config` installs the package and the
  pepper and leaves the service stopped (exit code 10).
- It exists (an upgrade, a reinstallation, or a reinstallation after `uninstall.sh` without `--purge-config`):
  `--config` and `--data-dir` are ignored with a message, the configuration, the pepper and the data are kept, and
  the service keeps its state: the package restarts it only if it was running, so a stopped or disabled service stays
  so. After a removal (the package was not installed) the kept configuration is validated and the service started as
  after a first installation. `--upgrade` refuses to run when KeysGateway is not installed and never asks questions.

The messages are in the language of `--lang`, otherwise of `LC_ALL`, `LC_MESSAGES` or `LANG` (`de_DE.UTF-8` is tried
as `de_DE`, then `de`); a key or a language without a translation is shown in English. Commands and outcomes (no
secret values) are appended to `/var/log/keysgateway-install.log` (root 0600). The log is opened once and written
through that descriptor; a link, a file of another owner or with more than one link, or a file that was replaced
while it was opened is refused. If the package cannot be installed, a service that was running before is started
again.

`uninstall.sh` stops and disables the service and removes the package (`dpkg -r` or `rpm -e`; with `--purge-config`
`dpkg --purge`). `--purge-config` also deletes `/etc/keysgateway` (configuration, certificates, token pepper, license key; refused
if it is a link or contains the data directory). Without `--silent` it asks before removing and whether to delete the
configuration. The data directory (`/var/lib/keysgateway` and the one of `data-dir.conf`) is never deleted; the script
prints where it is. Without `--purge-config` the drop-ins in `/etc/systemd/system/keysgateway.service.d/` are kept
(a reinstallation over the kept configuration needs them); `--purge-config` deletes the two that `install.sh` wrote
(`data-dir.conf` and `development-key.conf`, recognized by their first line) before it prints the paths at the end
(the data directory and the kept files), and leaves other drop-ins alone. The data directories themselves are never touched.

| Exit code | `install.sh` | `uninstall.sh` |
| --- | --- | --- |
| 0 | installed, and the service started (or kept its state on an upgrade, or `--no-start`) | removed (also when it was not installed) |
| 1 | failure (not root, no systemd, wrong machine type, unsupported package manager, checksum, dependencies, unusable data directory, a refused license key, cancelled, ...) | failure |
| 2 | usage error (also: questions without a terminal and without `--silent`; `--silent` with the Internal Server or Public Server license and no `--license-key-file` on a first installation) | usage error (also: questions without a terminal) |
| 10 | installed, but the service was not started: no configuration (`--silent` without `--config`), an invalid configuration, or the service did not start or stopped again | — |

How the packages are made: for each architecture the stage, `setup/Linux/pack/` and the installer messages are bundled
into a `.tar.gz` and unpacked on a builder, where `pack/pack.sh` makes both packages (`dpkg-deb --root-owner-group -Zxz`,
`rpmbuild -bb --target`; no root needed) and `pack/validate.sh` checks them: contents and denied files, owners
(root) and modes (directories 0755, nothing world-writable), control data and dependencies, `sh -n` and (if installed)
`shellcheck` of the maintainer scripts and the wrapper, `lintian` (accepted tags with reasons in
`pack/lintian-accepted-tags`), and `systemd-analyze verify` of the unit. The builder is not trusted with what is
signed: before signing, `setup/Linux/PayloadCheck.psm1` reads every returned package on the build machine (bsdtar and
.NET) and compares it with SHA-256 hashes computed from the local stage, `pack/` and the installer messages before the
bundle was sent: exactly the expected files with the same contents, owned by root, with the modes `pack.sh` sets and no
links or set-user-ID bits; the entries of the `.deb`'s control archive owned by root as well (uid and gid 0 and the
names `root`), because dpkg may keep those owners for the maintainer scripts it installs; the `.deb`'s members
(exactly `debian-binary`, `control.tar.*` and `data.tar.*`, in this
order, read by the check itself, because dpkg uses the first member of a name and bsdtar the last), its maintainer
scripts byte for byte and its control file; the `.rpm` scriptlets (from `pack/rpm/keysgateway.spec`), its header tags
(only an allowed set: no other scripts, triggers, relocation, file capabilities or package relations; a builder with
a newer rpm that adds a tag fails until the tag is added to the list) and the file list, modes, owners and SHA-256
digests in its header. Generated documentation (`copyright`, `changelog.Debian.gz`) is allowed without a hash. A
difference fails the build. The builder is chosen with `-LinuxBuild`:

- `container` (default): the image built from `setup/Linux/Dockerfile.builder` (`ubuntu:24.04`, pinned by digest and
  updated by Dependabot, with dpkg-dev, rpm, lintian, systemd, shellcheck; tagged with the Dockerfile's hash and built
  on first use). One container per
  architecture, without network, as an unprivileged user; the bundle and the results are copied with `docker cp`, so
  `-DockerContext <name>` may name a remote engine. The image packs both architectures (no emulation needed). The
  Docker CLI is `KEYSGATEWAY_DOCKER` or `docker` from `PATH`.
- `remote`: `-LinuxBuildHosts @{ x64 = 'user@host'; arm64 = 'user@host' }`, reached with `ssh`/`scp -o BatchMode=yes`
  (key authentication). Each host needs bash, tar, dpkg-deb and rpmbuild; lintian, systemd-analyze and shellcheck are
  used when installed (validate.sh prints `SKIPPED` otherwise). The work directory (`mktemp -d`) is removed afterwards.
  `build.ps1` probes every host it needs (`ssh -o BatchMode=yes -o ConnectTimeout=10 <host> true`) before the build
  starts, and the packager probes the host again before each use. When a host does not answer, the build lists it and
  waits: start the machine (or fix SSH access) and press Enter to check again, or type Q to stop. Without a console
  (standard input redirected, as in CI) the build fails at once instead. `KEYSGATEWAY_SSH` names another ssh for the
  probe.

The work files are in `artifacts/work/linux/`. Example: `pwsh setup/build.ps1 -Targets linux -Packages linux
-DockerContext <name>`.

Signing: `KEYSGATEWAY_SIGN_LINUX_CMD` names a command (not part of this repository) that is called with one directory
and must sign every `.rpm` in it in place and write an ASCII-armored detached signature `<file>.asc` for every other
file. Its output is never shown (a signing tool may echo secrets); a failure reports the exit code only, so run
the command by hand to see its messages. It is called for the packages (giving signed `.rpm` and `.deb.asc`) and, after `SHA256SUMS` is written, for
the checksums (`SHA256SUMS.asc`). Each time the result is verified on the builder against
`setup/keys/keysgateway-release.asc` (`pack/verify-signatures.sh`: `rpm -K` must report `digests signatures OK`,
`gpg --verify` for every `.asc`) before it goes to `artifacts/packages/`. Without the variable signing is skipped with
a message and the build reports the Linux packages as UNSIGNED; with `-RequireSigning` it is an error.
`KEYSGATEWAY_SIGN_LINUX_KEY` names another public key to verify against, only for a test of a signing command with a
throwaway key; the build says so when it is set, and refuses it with `-RequireSigning`. The command (a path, or a
name found on `PATH`) is refused, like the Windows one, when another local account can change it or a `PATH` folder
(see Signing).

`setup/keys/` holds the public OpenPGP keys:

| File | Key | Fingerprint |
|---|---|---|
| `keysgateway-release.asc` | `Allied Bits Ltd. (KeysGateway release signing) <info@alliedbits.com>`, RSA 4096 primary key with the sign and certify flags (it has no subkeys; only release signing uses it), expires 2029-12 | `4E78F7F6E8E8E007EA759C5052DCEAAFB007635F` |
| `allied-bits-master.asc` | `Allied Bits Ltd. <info@alliedbits.com>`, RSA 4096, certify only; it has certified the release key | `BF632A6C09720E18D8E009B567D0FEEFFDEB44E4` |

How users check them and the signatures: [Verifying a download](../docs/guide/security.md#verifying-a-download).

## Signing

`setup/sign.ps1 -Files <paths> [-Require]` signs with a command that is not part of this repository. The command is
named by the environment variable `KEYSGATEWAY_SIGN_PE_CMD` (default `C:\Tools\sign_pe.cmd`; a variable that names a
missing file is an error, while a missing default means no signing command) and is called once per
file with the file path as its only argument; its output is discarded and only its exit code counts. Each file gets
five attempts and counts as signed only when the signature is valid, the signer has `O=Allied Bits Ltd.` and there is
a timestamp. The script never handles passwords. `KeysGateway*.dll` and `KeysGateway.Server.exe` in the Windows
stages are signed, and the Windows license checker (`KeysGateway.LicenseCheck.exe`, which runs from Setup's temporary
folder) in the same call. Without a signing command signing is skipped with a message (an error with `-Require`).
The command runs in its own folder with `NoDefaultCurrentDirectoryInExePath=1`, so that `cmd.exe` does not look for
the programs it calls (`signtool`) in the current folder first; the Linux signing command runs the same way.
`pwsh setup/sign.ps1 -SelfTest` tests the retry and verification logic with a stand-in command, and the refusals of
an open signing command and an open PATH folder.

**Protect the signing machine.** Whatever can change the signing command, the build tools, the checkout or a package
source before a signed build can sign its own code as Allied Bits. Folders created directly under a drive root (such as
`C:\Tools`, `C:\Libs` or `C:\Projects`) inherit modify access for Authenticated Users, so every local account could
replace `sign_pe.cmd` or `ISCC.exe`. Before a signed build, on the machine that holds the signing token:

- Give the folders of the signing command, of Inno Setup and of the checkout exactly these rights, and check them with
  `icacls <dir>` (no `Users`, `Authenticated Users`, `Everyone` or inherited `(I)` entries):
  `icacls <dir> /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "<release user>:(OI)(CI)F"`.
  Files unpacked from archives often carry their own entries; from an elevated prompt, make everything below inherit
  the folder's rights with `icacls <dir>\* /reset /T /C`.
  Prefer `C:\Program Files` for build tools, which ordinary users cannot change. The build looks for Inno Setup only
  in the registered installation and in Program Files, never in a folder such as `C:\Libs` that any user could create.
- `icacls /inheritance:r` and `/reset /T` do not change owners: a file or folder that another account created in the
  checkout or the artifacts folder while they were open (for example `artifacts\stage`, or a changed `.git\config`,
  which can make `git status` run a program through `core.fsmonitor`) still belongs to that account, which can change
  it at any time. The build refuses such items and names them. Delete them (and the artifacts folder) and let the build
  create them again, or take ownership from an elevated prompt with `takeown /F <dir> /R /D Y` followed by
  `icacls <dir> /setowner "<release user>" /T /C`, or sign from a fresh clone in a newly created, locked folder.
- Put the checkout and the artifacts folder below folders in which other accounts cannot create files, up to the drive
  root. MSBuild reads `Directory.Build.props`, `Directory.Build.targets` and `Directory.Build.rsp`, NuGet every
  `NuGet.Config`, the compiler every `.globalconfig`, and `dotnet` `global.json` from the folders above a project.
  `C:\ProgramData` lets Users create files,
  and on a data drive such as `D:\` Authenticated Users may create files in the root itself. A folder in your profile,
  or one you locked as above directly under `C:\`, is fine.
- Use only `nuget.org` for packages. The repository's `nuget.config` clears every other source (machine and user
  feeds, local folders) and the fallback package folders, so local feeds of other projects take no part in a restore.
  The repository's own `Directory.Build.targets` and `Directory.Build.rsp` are empty; they end MSBuild's search for
  these files at the root, and the build passes `-noAutoResponse`. A signing build sets `NUGET_PACKAGES` (to
  `%USERPROFILE%\.nuget\packages` unless it is set already), which takes precedence over the `globalPackagesFolder` of
  any `NuGet.Config`, and checks that folder like the checkout.
- Keep `PATH` free of folders that other accounts can write to. The signing command calls `signtool` by name (and a
  Linux signing script `gpg`), so a program planted in any `PATH` folder would run with the token present. Remove
  such folders from the machine's `PATH` (System Properties, Environment Variables) or restrict them as above, and
  make sure no entry is a relative path or an unexpanded `%SystemRoot%`. For a single build, set `$env:PATH` in the
  build's console; the refusal prints a `PATH` without the offending folders.
- For Linux packages built in a container: protect the folders from which the Docker CLI loads its plug-ins, because
  `docker build` runs `docker-buildx.exe` from one of them. These are `cli-plugins` in the Docker configuration folder
  (`DOCKER_CONFIG`, else `%USERPROFILE%\.docker`), the folders listed in `cliPluginsExtraDirs` of its `config.json`,
  `C:\ProgramData\Docker\cli-plugins` (searched by Docker CLI 29.1.5 and earlier) and
  `C:\Program Files\Docker\cli-plugins`. `C:\ProgramData\Docker\cli-plugins` usually does not exist, and any local
  user can create it. Create each missing one as an administrator, already locked (the refusal prints a command that does so; or make sure that
  other accounts cannot create it), and restrict the ones that exist. The configuration folder and its `config.json`
  must be locked too: whoever can change `config.json` can add a plug-in folder or a credential helper (a program that
  `docker` runs).
- Build from a clean checkout of the release tag, without files marked skip-worktree or assume-unchanged.

What `build.ps1` checks before a build that signs (with `-RequireSigning`, or whenever a signing command is
configured and `-SkipSigning` is not given); it lists every problem and stops before building anything:

- The machine: no `PATH` folder that an account other than SYSTEM, Administrators, TrustedInstaller and the current
  user can write to (as owner or through an access entry, on the folder or a folder above it), a missing one that such
  an account could create, or a relative entry. The signing commands (`KEYSGATEWAY_SIGN_PE_CMD` or
  `C:\Tools\sign_pe.cmd`, and `KEYSGATEWAY_SIGN_LINUX_CMD`), the Inno Setup compiler and every program the build and
  the packagers run (`dotnet`, `git`, `docker`, `ssh`, `scp`, `pwsh`, bsdtar) must not be changeable by such an
  account either. With Linux packages built in a container, the Docker configuration folder, its `config.json` and the
  Docker CLI plug-in folders listed above are checked the same way as `PATH` folders. So are the checkout, the
  artifacts folder (`-ArtifactsDir`, by default `artifacts` in the checkout) and the NuGet packages folder: another
  account that could write to them could replace a staged file before it is signed. In the checkout and the artifacts
  folder every file and folder is checked as well: each must belong to SYSTEM, Administrators, TrustedInstaller or the
  current user, and no access entry on it (its own or an inherited one) may give another account a right that changes
  it. No file that MSBuild, NuGet, the compiler or `dotnet` read (`Directory.Build.*`, `Directory.Packages.props`,
  `Directory.Solution.*`, `nuget.config`, `global.json`, `.globalconfig`) may be in a folder above the checkout.
- Which rights count depends on how the build uses the item:
  - on a program: write, append, delete, change permissions and take ownership;
  - on a searched folder (a `PATH` or plug-in folder, the checkout, the artifacts folder, or the nearest existing
    folder of a missing one): also create files or folders and delete children;
  - on the folder that holds a program: the same as on a searched folder. A program loads libraries from its own
    folder and its subfolders (a `<program>.local` folder redirects them). `dotnet` loads `host\fxr`, the SDK and the
    runtime from the folders below its own, so every folder below the `dotnet` folder is checked as well. A program
    from a Git for Windows or MSYS2 installation (its folder, or one or two folders above it, holds
    `usr\bin\msys-2.0.dll` or a `mingw64`, `mingw32`, `clangarm64`, `clang64` or `ucrt64` folder) loads libraries
    from sibling folders (`Git\cmd\git.exe` runs `Git\mingw64\bin\git.exe`, which loads `mingw64\bin` and `usr\bin`)
    and the MSYS runtime reads `<root>\etc`, so every folder below the installation's root is checked. A tree found
    safe is not walked again in the same build (also not after `sign.ps1` and the packagers import the build module
    again) while its root folder is unchanged; a new build walks it again;
  - on the folders above a program: delete children, delete, change permissions and take ownership. A program reads
    nothing from these folders, so creating files or folders there (as Windows lets Users do below some drive roots)
    changes nothing it runs. This keeps tools in folders such as `C:\Libs\Inno Setup 6`, locked below an open
    `C:\Libs`, usable;
  - on the folders above the checkout and the artifacts folder, up to and including the drive root: also create
    files, because the tools read files from there (see above). Creating folders there does not count.

  Junctions, symbolic links and mount points are followed: the path as given (up to and including each link, which
  whoever can replace it could point elsewhere) and the final path are both checked.
  The build sets `KEYSGATEWAY_SIGNING_BUILD=1` for its run: the programs are resolved to full paths,
  checked and run by those paths, also by `setup/sign.ps1` and the packagers. `setup/sign.ps1` and the Linux packager
  check their signing command and `PATH` themselves as well.
- Right before each signing step (the Windows binaries of each runtime, the Windows installers, the Linux packages,
  `SHA256SUMS`) the build checks the checkout and the artifacts folder (with every file and folder in them), the NuGet
  packages folder and the folders above the checkout again, so that a file added or changed there while the build ran
  is found before anything is signed.
- The checkout: every `bin` and `obj` folder under `src/` and `tests/` is deleted first (MSBuild imports
  `obj/*.props` and `obj/*.targets`). Then the build refuses a checkout with changed or untracked files; with files
  marked skip-worktree or assume-unchanged (`git ls-files -v` shows them with `S` or a lower-case letter), whose local
  changes `git status` does not show; with ignored
  files under `src/` or `tests/`, or ignored files at the root that MSBuild, NuGet or `dotnet` read (`*.user`,
  `Directory.Build.*`, `Directory.Packages.*`, `*.props`, `*.targets`, `*.rsp`, `nuget.config`, `global.json`);
  with such a file in a folder above the repository (MSBuild and NuGet search there too); with a HEAD without the tag
  `v<version>`; or when the tag `v<version>` on the remote `origin` (`git ls-remote`, an annotated tag peeled) is
  missing, points at another commit, or cannot be read. `-SkipPublish` is refused, because the publish output would
  not come from this checkout, and so is `-VersionOverride`. List the ignored files with
  `git ls-files --others --ignored --exclude-standard`.

The build manifest records the SDK that `dotnet --version` reports in the repository root (where `global.json` is),
whatever the current folder of the build.

A test of the signing set-up from a checkout that is not a published release tag: set
`KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING` and leave out `-RequireSigning`. The checkout checks are skipped (the machine
checks are not), and signing happens because a signing command exists:

```powershell
$env:KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING = '1'; pwsh setup/build.ps1 -Targets windows -Packages xcopy,windows
```

The variable is refused together with `-RequireSigning`, so a release build always has every check.
`pwsh setup/test/build-trust-test.ps1` tests these checks without building or signing anything.

## Tests

```powershell
pwsh setup/test/windows-installer-test.ps1 [-UnitOnly] [-RequireAllArchitectures] [-KeepWork] [-LicenseKeyFile <file> [-LicenseKeyType internal|public]]
```

Run the build with `-Packages windows` first. Without elevation (or with `-UnitOnly`) it runs the unit tests of
`kg-setup.ps1` (`setup/test/kg-setup-unit-test.ps1`) in Windows PowerShell 5.1 and PowerShell 7 and checks the
installer files: the installer of the host architecture must exist, and a missing one of the other architecture
is a note unless `-RequireAllArchitectures` is given (the release workflow gives it). Run elevated, it also installs, upgrades (two more builds made with `-VersionOverride`), repairs and
uninstalls the real service for the host architecture; it refuses to run when KeysGateway is already installed and
removes everything it created at the end. `-ArtifactsDir` may also name a folder that holds only `packages/`, such as
a signed release built on another computer: the build manifest and `KeysGateway.Server.exe` then come from the
XCOPY package (`keysgateway-<version>-<rid>.zip`) of the same build.
The license key refusals (no `/LICENSEKEYFILE`, a missing file, a corrupted key, an installed key that does not
cover the build) run always; a valid key needs a key signed by the production signer, given with `-LicenseKeyFile`,
and is skipped (reported) without it.

```powershell
pwsh setup/test/run-linux-tests.ps1 -ArtifactsDir <dir N> -NextArtifactsDir <dir N+1> -DockerContext <name> [-Arch x64|arm64] [-Distributions ubuntu-24.04,debian-12,rocky-9] [-ScriptsFromSource] [-KeepContainers]
```

Run two builds with `-Packages linux` first, the second with a higher `-VersionOverride` and `-SkipSigning` (for the upgrade tests),
into separate artifacts directories. For each distribution the test builds an image with systemd, starts a
privileged container with systemd as PID 1 on the Docker engine of `-DockerContext` (or `-DockerHost <uri>`; the
engine's architecture must match `-Arch`) and runs `setup/test/linux-package-test.sh` in it as root with `KG_TEST_DESTRUCTIVE=1` (the script is destructive and refuses to run outside a container or without that variable): argument,
language and pre-check errors; a silent installation without a configuration (exit 10); a silent installation with a
Development configuration and a pepper file (service active, `/health/live` 200, the hardening settings in
`systemctl show` and in the running process, the service user, name resolution under the address-family restriction,
neither the pepper nor the development key in the journal, in a process command line or in the install log); an
upgrade of a stopped and disabled service (kept so) and of a running one (restarted, configuration, pepper and data
kept); a reinstallation of the same version in German and with a language that has no translation; uninstall with and
without `--purge-config` and `dpkg --purge` / `rpm -e` (data kept); an invalid configuration (exit 10, errors in the
journal); data-directory refusals (a space or `;`, a trailing slash, a link, a non-empty directory, another owner) and a custom data directory; a stale data-directory drop-in; a direct package installation configured with the `keysgateway` command (pepper root 0600, configuration `root:keysgateway` 0640, also with `--force` and a relative `--out`); a refused downgrade; an interactive installation through a terminal; license keys without a valid key (a missing
`--license-key-file` with `--silent` is a usage error; a missing, a corrupted and a standard-input key are refused with
the reason and install nothing; interactive refusals of a key file and of a pasted key of 25 lines and 1,545
characters with cancel, and "back" to the noncommercial license, which installs; an installed key that does not cover
the build stops `--upgrade` before the package changes; a link at `license.key.old` is refused; a noncommercial
upgrade renames the key to `license.key.old`, interactively only after a yes; `--purge-config` deletes it; the key text
is in no log); the license check without libssl and with `--no-deps` (a fake `ldconfig` that lists nothing: the
OpenSSL package is named); and a missing libssl with `--no-deps` (the missing package is named). Docker containers create no credentials directory for `LoadCredential=`,
so the test adds a drop-in that gives the service a copy of the pepper in a runtime directory instead; the checks that
depend on it are marked `[container substitute]`, and `LoadCredential=` itself (and `keysgateway config validate` run
by root) must be checked on a real systemd host. The output of each container goes to
`<ArtifactsDir>/logs/linux-test-<distribution>-<arch>.log`.

```powershell
pwsh setup/test/build-trust-test.ps1
```

Tests the checks of a build that signs without building or signing anything: a program, a Linux signing command and
a `PATH` folder in a temporary folder that Everyone can write to are refused; which rights count, with synthetic
access entries for Users on locked folders in the user's profile (create files or folders on a folder above the
program's folder pass; create files or folders in the program's folder, delete children, delete or change permissions
on an ancestor, write or append on the program, create folders in a searched folder are refused); links (a program
behind a junction into a tree that others can write to, or behind a junction that others can replace, is refused; one
into a locked tree passes); a `dotnet` folder (a subfolder that others can write to, or a junction below it into such
a tree, is refused); a Git for Windows and an MSYS2 installation (`cmd\git.exe` is refused when others can write to
`mingw64\bin`, MSYS2's `bsdtar.exe` when they can change its `etc`); the cache of the tool trees (kept across the
module's re-import within a build, dropped at its end, not used once a folder was added to the tree); the checkout (a
locked checkout below a folder in which others can create files is refused, one below a folder in which they can only
create folders passes, and a `Directory.Build.targets`, `NuGet.Config` or `.globalconfig` placed above it after the
first check is found by the check before signing, which `build.ps1` makes before each signing step); the items in the
checkout and the artifacts folder (a `.git\config` with an access entry for Users and a staged file that inherits one
from `artifacts\stage` are refused, an owner outside the trusted accounts is reported, and, run elevated, a file in
`.git\hooks` owned by Users is refused); the Docker configuration (a `config.json` or a configuration folder that others can change, or a missing
configuration folder that they can create, is refused) and the Docker CLI plug-in folders (the list, a missing one
under a locked folder passes, a missing one that others can create or an existing one that others can write to is
refused) (Windows; the rights are set with `icacls` and the folders are deleted afterwards). Also, with a small MSBuild
project below a folder that holds a `Directory.Build.targets` and a `Directory.Build.rsp`: both are used without the
repository's root files, `-noAutoResponse` keeps the `.rsp` out, and copies of the repository's empty root files stop
the search; `KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING` with `-RequireSigning` and `-VersionOverride` in a build that
signs are refused; the manifest's SDK comes from the repository root; and on a temporary repository with a local bare
repository as `origin`: `bin` and `obj` are deleted, ignored build inputs under `src/` and at the root and files marked
skip-worktree or assume-unchanged are refused, and a tag that is missing on `origin`, points at another commit there,
or an `origin` that cannot be reached is refused. CI runs it on Linux next to the signing self-test and on Windows.

```powershell
pwsh setup/test/build-unit-test.ps1
```

Tests the build helpers that need no publish: the release date is `yyyy-MM-dd`, the UTC date of the HEAD commit (also
for a commit late in the evening west of UTC, whose local date differs) and an error outside a git checkout; a release
date that is not a real date and an unknown runtime identifier are refused by the publish helpers; a stage holding
`AlliedBits.LicenseKeyLib.Generation.dll`, a `.pfx`, a `.p12`, a `.key` or a `testsigner*` file (also in a subfolder)
is refused, as is such a file in the installer bundle (`Assert-KgNoDeniedFiles`); the manifest records the release date
and a manifest without one is refused. CI runs it in the packaging-scripts job.

```powershell
pwsh setup/test/linux-payload-test.ps1
```

Tests the package check (`setup/Linux/PayloadCheck.psm1`) without a Linux builder: synthetic `.deb` and `.rpm`
packages laid out like `pack.sh`'s must pass, and each change a builder could make (a changed, added or missing file, a
mode, owner (in a `.deb`, the numeric owner and the owner names must both be root, in the data and in the control archive), set-user-ID bit or link, a changed maintainer script or scriptlet, a duplicate, missing, extra or reordered `.deb` member, an extra rpm script
or program (`%pretrans`, `%posttrans`), another rpm header tag, a header tag that appears twice, scriptlet flags, an
rpm header that does not describe its payload, a denied file such as `testsigner.pfx` even when the stage holds it too) must be refused; the installer
bundle (`New-KgInstallerBundle`) holds the license checker as `bin/keysgateway-license-check` (0755, listed in its
`SHA256SUMS`) and no denied file, and a checker that is missing or not a Linux (ELF) executable, or a denied file, fails
it; a bsdtar without xz support is refused with a
message that says what is missing; and `KEYSGATEWAY_BSDTAR` is used when set (a missing file, a name without a path
or a bsdtar without xz support is refused, and no other is tried). Needs bsdtar; CI runs it in the packaging-scripts job.

```powershell
pwsh setup/test/xcopy-test.ps1 [-DockerContext <name>] [-SkipUpgrade] [-SkipImage]
```

Run the build first. The test checks package names, `SHA256SUMS`, excluded files, tar modes and the manifest version
for all four packages, then runs the package of the host runtime identifier (configuration with `config init`,
`/health/live`, a token and the Vault API, stop, upgrade over the first extraction with a second build made with
`-VersionOverride`). It also checks that every manifest has a release date and that no package holds the license
checker. With `-DockerContext` it also runs the Linux package in an `ubuntu:24.04` container on that context and probes
the health endpoint from inside the container, and (unless `-SkipImage`) builds the server image there with
`--build-arg RELEASE_DATE`, runs `admin help` in it, and checks that a build without `RELEASE_DATE` fails.

## Packages from CI

`.github/workflows/ci.yml` runs the translation test, the signing self-test, the build trust test and the XCOPY build and test on every
push and pull request. `.github/workflows/release.yml` builds the XCOPY packages, the Windows installers (Inno Setup
from Chocolatey, `windows-installer-test.ps1 -UnitOnly`) and the Linux packages for x64 and arm64 (container build,
then `run-linux-tests.ps1` in systemd containers on the runner's Docker engine). These packages are unsigned and are
kept only as workflow artifacts (`packages-windows`, `packages-linux-x64`, `packages-linux-arm64`); they are never
attached to the GitHub release. The signing command needs a hardware token, so the signed packages are built on the
release machine with `setup/build.ps1 -RequireSigning` and uploaded to the GitHub release by hand
(`gh release upload vX.Y.Z <packages>/*`, including `SHA256SUMS`).

### Publishing a release

`release.yml` publishes only for a tag `vX.Y.Z` that matches `<Version>` and has a `## [X.Y.Z]` section in
`CHANGELOG.md`, and only when all of this is set up in GitHub and on nuget.org:

1. Repository variable `KEYSGATEWAY_PUBLISH` set to `true`. Without it, every run is a dry run.
2. An environment named `release` with required reviewers, and under **Deployment branches and tags** the rule
   "Selected branches and tags" with the single tag pattern `v*`. The publish job waits for the reviewers' approval.
   The tag rule matters: the workflow file comes from the ref being run, and nuget.org's Trusted Publishing policy
   binds the repository, the workflow file name and the environment, not the ref. Without the rule, anyone who can
   push a branch could run a modified `release.yml` from it and publish with a single approval.
3. A tag ruleset for `v*` that lets only the maintainers create, update or delete such tags (Settings, Rules,
   Rulesets, target: tags), so that the tag rule above cannot be met by any writer.
4. On nuget.org, signed in as the account that owns the packages: **Trusted Publishing**, add a policy of type
   GitHub Actions with repository owner `Allied-Bits-Ltd`, repository `KeysGateway`, workflow file `release.yml` (the
   file name only, without `.github/workflows/`) and environment `release`.
5. Repository variable `NUGET_USER` set to that nuget.org account name (the profile name, not the e-mail address).

No NuGet API key is stored in GitHub. The publish job has `id-token: write`, and the `NuGet/login` action exchanges
the job's GitHub OIDC token for a nuget.org API key that is valid for one hour.

The dry run does not reach the publish job, so it does not test this exchange. The first real test is the push of the
first release tag; if the exchange fails, nothing has been pushed to nuget.org, ghcr.io or the GitHub release yet,
because the NuGet push is the first publishing step. nuget.org may keep a new policy only temporarily active, for 7
days, until a successful publish locks it to the repository (it says this usually happens with private repositories).
If it has become inactive before the release, restart the 7-day window on the policy's page on nuget.org.

The publish job records signed build provenance (`actions/attest-build-provenance`) for the image index, each
platform image and the NuGet packages (`.nupkg` and `.snupkg`), and the release notes say how to verify them. The
packages on nuget.org also carry nuget.org's repository signature, so the attestation matches the files attached to
the GitHub release, not the ones downloaded from nuget.org. CI and the release jobs install the SDK that
`global.json` names (`global-json-file`).

After the first publish, make the `keysgateway` package on ghcr.io public (package settings, Change visibility).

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

## The icon

The logo is in `assets/` (`keysgateway-<size>.png`, `keysgateway.svg`, and `keysgateway.ico`). It is used by:

- `KeysGateway.Server.exe` (`<ApplicationIcon>` in `KeysGateway.Server.csproj`),
- the Windows installer and uninstaller (`SetupIconFile`) and its wizard pictures, `setup/Windows/images/*.bmp`
  (`WizardImageFile`, `WizardSmallImageFile`, one file per DPI scale),
- the `.deb` and `.rpm` packages, in the hicolor icon theme (`usr/share/icons/hicolor/<size>/apps/keysgateway.png` and
  `scalable/apps/keysgateway.svg`): `make-packages-linux.ps1` copies the files of `assets/` into the build bundle (`pack/icons`),
  `pack.sh` installs them, and the payload check (`Get-KgLinuxIcons` in `PayloadCheck.psm1`) expects exactly these files,
- the NuGet packages (`PackageIcon`, `assets/keysgateway-128.png`, in `Directory.Build.props`),
- the README and the user guide (`docs/guide/images/keysgateway.png`, copied to `docs/images` in the stage).

`pwsh tools/make-icon-assets.ps1` (Windows) rebuilds `keysgateway.ico` and the wizard pictures from the logo PNGs; commit
the results. A new logo means new `keysgateway-<size>.png` and `.svg` files, a copy of the 128-pixel one in
`docs/guide/images/keysgateway.png`, and a run of that script.

## Adding the platform packagers

The Windows and Linux packagers are separate scripts that `build.ps1` calls when requested and when they exist:

- `setup/Windows/make-setup-windows.ps1 -StageRoot <dir> -Rids <win rids> -Version <v> -PackagesDir <dir> -ArtifactsDir <dir> [-InnoSetupPath <path>]`
- `setup/Linux/make-packages-linux.ps1 -StageRoot <dir> -Rids <linux rids> -Version <v> -PackagesDir <dir> -ArtifactsDir <dir> -LicenseChecks <rid -> checker path> -LinuxBuild <container|remote> [-LinuxBuildHosts <hashtable>] [-DockerContext <name>] [-RequireSigning] [-SkipSigning]`
  (and, after the checksums are written, `-SignChecksums` with the same builder parameters)

`<StageRoot>/<rid>` is the stage of each runtime identifier. `SHA256SUMS` is rewritten afterwards over everything in
the packages directory.
