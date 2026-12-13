# Building the KeysGateway packages

`setup/build.ps1` publishes the server for each target, stages the result, writes a build manifest, signs the Windows
binaries and makes the packages. Full user documentation of the packages is in the guide; this file is for people who
build them.

## Prerequisites

- PowerShell 7.3 or later (`pwsh`). The scripts run on Windows and Linux.
- The .NET SDK named in `global.json` (a newer feature band or major version is accepted).
- Optional, Windows only: a code-signing command (see Signing).
- For `-Packages windows`: Inno Setup 6.3 or later (`ISCC.exe`; see The Windows installer).
- Optional: Docker, for the Linux container run test (`xcopy-test.ps1 -DockerContext <name>`) and for the Linux
  packages built in a container (see The Linux packages).
- For `-Packages linux -LinuxBuild remote`: OpenSSH (`ssh`, `scp`) with key authentication to the build hosts.

## Running the build

```powershell
pwsh setup/build.ps1 -Targets all -Packages xcopy
```

| Parameter | Meaning |
| --- | --- |
| `-Targets` | `win-x64`, `win-arm64`, `linux-x64`, `linux-arm64` (comma separated), or `all`, `windows`, `linux`. Default `all`. |
| `-Packages` | `xcopy`, `windows`, `linux` (comma separated) or `all`. Default `xcopy`. `windows` makes the Inno Setup installers (`setup/Windows/make-setup-windows.ps1`); `linux` makes the `.deb` and `.rpm` packages (`setup/Linux/make-packages-linux.ps1`). |
| `-SkipPublish` | Reuse `artifacts/publish/<rid>` from an earlier run. |
| `-RequireSigning` | Fail when no signing command is configured (the Windows one, and with `-Packages linux` also the Linux one). Without it that only skips signing (the build reports UNSIGNED). A configured command that fails always fails the build. |
| `-SkipSigning` | Do not sign (local builds). |
| `-LinuxBuild`, `-LinuxBuildHosts`, `-DockerContext` | Validated here and passed to the Linux packager: `container` or `remote`, the build host per architecture (`@{ x64 = 'user@host'; arm64 = 'user@host' }` or `'x64=user@host,arm64=user@host'`), and the Docker context for container builds. |
| `-VersionOverride` | Test only: builds with another version, to make a "newer" build for upgrade tests. Release builds always use `<Version>` in `Directory.Build.props`. |
| `-ArtifactsDir` | Output directory. Default `artifacts` in the repository root (not committed). |
| `-InnoSetupPath` | Inno Setup's folder or `ISCC.exe`. Default: `KEYSGATEWAY_ISCC`, then `C:\Libs\Inno Setup 6`, then the registered Inno Setup 6 installation, then Program Files. |

The build prints `BUILD FAILED: <reason>` and exits with code 1 on any error. A transcript is written to
`artifacts/logs/build-<timestamp>.log`.

## Outputs

```
artifacts/publish/<rid>/    raw publish output (self-contained, not single-file, not trimmed, no .pdb)
artifacts/stage/<rid>/      cleaned and signed stage; every package is made from it
artifacts/packages/         keysgateway-<version>-<rid>.zip (Windows) or .tar.gz (Linux), the installers
                            (setup.exe, .deb, .rpm, the Linux installer .tar.gz) requested, and SHA256SUMS; emptied at the start of every build, so it holds exactly the packages of the last run
artifacts/logs/             build logs
```

The stage contains the binaries, `LICENSE.md` (the PolyForm Noncommercial and Free Trial licenses), the two commercial
licenses `LICENSE-Commercial-Internal-Server.md` and `LICENSE-Commercial-Public-Server.md` (all three from the repository's
root), `THIRD-PARTY-NOTICES.md`, `appsettings.example.json`, the user guide in
`docs/` and `build-manifest.json` / `build-manifest.env` (version, runtime identifier, commit, dirty flag, signed flag,
file count). The guide's links to files outside `docs/guide` become links to the repository at the release tag
`v<version>`, which is also where `README.txt`, the installers and the package descriptions point for the guide online.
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

The installer needs Windows 10 1809 / Server 2019 or later and administrator rights. It installs the binaries to
`C:\Program Files\KeysGateway` (selectable) and the helper `setup\kg-setup.ps1` (Windows PowerShell 5.1), which
creates the `KeysGateway` service (account `NT SERVICE\KeysGateway`, delayed automatic start, restart on failure),
restricts `C:\ProgramData\KeysGateway\config`, `...\logs` and the data directory (default
`C:\ProgramData\KeysGateway\data`) to SYSTEM, Administrators and the service, registers the Event Log source
`KeysGateway`, adds the firewall rule `KeysGateway` for the ports that listen beyond the loopback interface, creates the
token pepper `config\secrets\token-pepper` and the configuration (never overwriting either), validates the
configuration and starts the service only when it is valid. Each step is logged to
`C:\ProgramData\KeysGateway\logs\setup.log`. The configuration it writes sends the service's log to
`...\logs\keysgateway.log` (`Logging:File`) and its warnings to the Event Log source `KeysGateway` (`Logging:EventLog`);
both are described in [configuration.md](../docs/guide/configuration.md#loggingfile). An upgrade or repair (same `AppId` installed) skips the configuration
pages, keeps the configuration, the pepper and the start type, and starts the service again only if it was running.
For the Development (evaluation) backend the installer generates the development key into the service's registry
`Environment` value, which local users can read; the page warns that it is not for production keys. Uninstalling
deletes the service and with it that key, while the data directory is kept: a later installation generates a new key
and cannot open the evaluation data. `kg-setup.ps1 -Action Remove` logs this (never the key) and returns the message
`DevelopmentKeyRemoved`, which the uninstaller shows.

Silent use: `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LANG=<en|de> /LOG=<file> /LICENSE=<type> /DIR=<folder> /DATADIR=<folder>
/CONFIG=<appsettings.json> /PEPPERFILE=<file> /NOFIREWALL /NOSTART`. `/CONFIG` and `/PEPPERFILE` are copied into the
configuration folder only when it has no `appsettings.json` or `token-pepper` yet. A silent first installation without
`/CONFIG` installs no configuration (`config\appsettings.example.json` shows the settings) and does not start the
service. Uninstall: `unins000.exe /VERYSILENT [/PURGECONFIG]` removes the service, the firewall rule, the Event Log
source and the binaries; the configuration and logs are deleted only with `/PURGECONFIG` (interactively: a question,
default No); the data directory is never deleted.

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
Windows folder, Program Files and ProgramData folders other than `ProgramData\KeysGateway` are refused. After locking
the folders the helper checks them again, so nothing planted between check and lock survives. For a custom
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
`lib/log.sh`, `messages/<lang>.msg`, the `.deb` and the `.rpm` of the architecture (with their `.asc` signatures
when signed) and `SHA256SUMS` over the two packages. The bundle's own `SHA256SUMS` only protects the packages
against a damaged download of the bundle, not the scripts: first check the tarball against the release `SHA256SUMS`
(and that file against its signature `SHA256SUMS.asc` with the release key), then unpack it in a directory that only
root can write to (for example `sudo install -d -m 0700 /root/keysgateway-installer` and `sudo tar -xzf ... -C
/root/keysgateway-installer`), because root runs the scripts from there. Then run the scripts as root (bash 4 or
later, systemd):

```
sudo ./install.sh [--silent] [--license <type>] [--lang <ll[_CC]>] [--data-dir <dir>] [--config <file>] [--pepper-file <file>] [--no-start] [--no-deps] [--upgrade]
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
`dpkg --purge`). `--purge-config` also deletes `/etc/keysgateway` (configuration, certificates, token pepper; refused
if it is a link or contains the data directory). Without `--silent` it asks before removing and whether to delete the
configuration. The data directory (`/var/lib/keysgateway` and the one of `data-dir.conf`) is never deleted; the script
prints where it is. Without `--purge-config` the drop-ins in `/etc/systemd/system/keysgateway.service.d/` are kept
(a reinstallation over the kept configuration needs them); `--purge-config` deletes the two that `install.sh` wrote
(`data-dir.conf` and `development-key.conf`, recognized by their first line) before it prints the paths at the end
(the data directory and the kept files), and leaves other drop-ins alone. The data directories themselves are never touched.

| Exit code | `install.sh` | `uninstall.sh` |
| --- | --- | --- |
| 0 | installed, and the service started (or kept its state on an upgrade, or `--no-start`) | removed (also when it was not installed) |
| 1 | failure (not root, no systemd, wrong machine type, unsupported package manager, checksum, dependencies, unusable data directory, ...) | failure |
| 2 | usage error (also: questions without a terminal and without `--silent`) | usage error (also: questions without a terminal) |
| 10 | installed, but the service was not started: no configuration (`--silent` without `--config`), an invalid configuration, or the service did not start or stopped again | — |

How the packages are made: for each architecture the stage, `setup/Linux/pack/` and the installer messages are bundled
into a `.tar.gz` and unpacked on a builder, where `pack/pack.sh` makes both packages (`dpkg-deb --root-owner-group -Zxz`,
`rpmbuild -bb --target`; no root needed) and `pack/validate.sh` checks them: contents and denied files, owners
(root) and modes (directories 0755, nothing world-writable), control data and dependencies, `sh -n` and (if installed)
`shellcheck` of the maintainer scripts and the wrapper, `lintian` (accepted tags with reasons in
`pack/lintian-accepted-tags`), and `systemd-analyze verify` of the unit. The builder is chosen with `-LinuxBuild`:

- `container` (default): the image built from `setup/Linux/Dockerfile.builder` (`ubuntu:24.04` with dpkg-dev, rpm,
  lintian, systemd, shellcheck; tagged with the Dockerfile's hash and built on first use). One container per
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
file. It is called for the packages (giving signed `.rpm` and `.deb.asc`) and, after `SHA256SUMS` is written, for
the checksums (`SHA256SUMS.asc`). Each time the result is verified on the builder against
`setup/keys/keysgateway-release.asc` (`pack/verify-signatures.sh`: `rpm -K` must report `digests signatures OK`,
`gpg --verify` for every `.asc`) before it goes to `artifacts/packages/`. Without the variable signing is skipped with
a message and the build reports the Linux packages as UNSIGNED; with `-RequireSigning` it is an error.
`KEYSGATEWAY_SIGN_LINUX_KEY` names another public key to verify against, only for a test of a signing command with a
throwaway key; the build says so when it is set, and refuses it with `-RequireSigning`.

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
stages are signed. Without a signing command signing is skipped with a message (an error with `-Require`).
`pwsh setup/sign.ps1 -SelfTest` tests the retry and verification logic with a stand-in command.

## Tests

```powershell
pwsh setup/test/windows-installer-test.ps1 [-UnitOnly] [-RequireAllArchitectures] [-KeepWork]
```

Run the build with `-Packages windows` first. Without elevation (or with `-UnitOnly`) it runs the unit tests of
`kg-setup.ps1` (`setup/test/kg-setup-unit-test.ps1`) in Windows PowerShell 5.1 and PowerShell 7 and checks the
installer files: the installer of the host architecture must exist, and a missing one of the other architecture
is a note unless `-RequireAllArchitectures` is given (the release workflow gives it). Run elevated, it also installs, upgrades (two more builds made with `-VersionOverride`), repairs and
uninstalls the real service for the host architecture; it refuses to run when KeysGateway is already installed and
removes everything it created at the end. `-ArtifactsDir` may also name a folder that holds only `packages/`, such as
a signed release built on another computer: the build manifest and `KeysGateway.Server.exe` then come from the
XCOPY package (`keysgateway-<version>-<rid>.zip`) of the same build.

```powershell
pwsh setup/test/run-linux-tests.ps1 -ArtifactsDir <dir N> -NextArtifactsDir <dir N+1> -DockerContext <name> [-Arch x64|arm64] [-Distributions ubuntu-24.04,debian-12,rocky-9] [-ScriptsFromSource] [-KeepContainers]
```

Run two builds with `-Packages linux` first, the second with a higher `-VersionOverride` (for the upgrade tests),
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
journal); data-directory refusals (a space or `;`, a trailing slash, a link, a non-empty directory, another owner) and a custom data directory; a stale data-directory drop-in; a direct package installation configured with the `keysgateway` command (pepper root 0600, configuration `root:keysgateway` 0640, also with `--force` and a relative `--out`); a refused downgrade; an interactive installation through a terminal; and a missing libssl with
`--no-deps` (the missing package is named). Docker containers create no credentials directory for `LoadCredential=`,
so the test adds a drop-in that gives the service a copy of the pepper in a runtime directory instead; the checks that
depend on it are marked `[container substitute]`, and `LoadCredential=` itself (and `keysgateway config validate` run
by root) must be checked on a real systemd host. The output of each container goes to
`<ArtifactsDir>/logs/linux-test-<distribution>-<arch>.log`.

```powershell
pwsh setup/test/xcopy-test.ps1 [-DockerContext <name>] [-SkipUpgrade]
```

Run the build first. The test checks package names, `SHA256SUMS`, excluded files, tar modes and the manifest version
for all four packages, then runs the package of the host runtime identifier (configuration with `config init`,
`/health/live`, a token and the Vault API, stop, upgrade over the first extraction with a second build made with
`-VersionOverride`). With `-DockerContext` it also runs the Linux package in an `ubuntu:24.04` container on that
context and probes the health endpoint from inside the container.

## Packages from CI

`.github/workflows/ci.yml` runs the translation test, the signing self-test and the XCOPY build and test on every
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
2. An environment named `release` with required reviewers. The publish job waits for their approval.
3. On nuget.org, signed in as the account that owns the packages: **Trusted Publishing**, add a policy of type
   GitHub Actions with repository owner `Allied-Bits-Ltd`, repository `KeysGateway`, workflow file `release.yml` (the
   file name only, without `.github/workflows/`) and environment `release`.
4. Repository variable `NUGET_USER` set to that nuget.org account name (the profile name, not the e-mail address).

No NuGet API key is stored in GitHub. The publish job has `id-token: write`, and the `NuGet/login` action exchanges
the job's GitHub OIDC token for a nuget.org API key that is valid for one hour.

The dry run does not reach the publish job, so it does not test this exchange. The first real test is the push of the
first release tag; if the exchange fails, nothing has been pushed to nuget.org, ghcr.io or the GitHub release yet,
because the NuGet push is the first publishing step. nuget.org may keep a new policy only temporarily active, for 7
days, until a successful publish locks it to the repository (it says this usually happens with private repositories).
If it has become inactive before the release, restart the 7-day window on the policy's page on nuget.org.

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

## Adding the platform packagers

The Windows and Linux packagers are separate scripts that `build.ps1` calls when requested and when they exist:

- `setup/Windows/make-setup-windows.ps1 -StageRoot <dir> -Rids <win rids> -Version <v> -PackagesDir <dir> -ArtifactsDir <dir> [-InnoSetupPath <path>]`
- `setup/Linux/make-packages-linux.ps1 -StageRoot <dir> -Rids <linux rids> -Version <v> -PackagesDir <dir> -ArtifactsDir <dir> -LinuxBuild <container|remote> [-LinuxBuildHosts <hashtable>] [-DockerContext <name>] [-RequireSigning] [-SkipSigning]`
  (and, after the checksums are written, `-SignChecksums` with the same builder parameters)

`<StageRoot>/<rid>` is the stage of each runtime identifier. `SHA256SUMS` is rewritten afterwards over everything in
the packages directory.
