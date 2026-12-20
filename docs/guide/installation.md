# Installation

This page describes the three ways to install a KeysGateway release: the **XCOPY package** (a folder you copy), the
**Windows installer** and the **Linux packages** (with an installer script). For the choice between them, the
container image and the manual steps, see [Deployment](deployment.md). To build the packages yourself, see
[Building the packages](building.md).

Before you start, read [Verifying a download](security.md#verifying-a-download) and prepare what the gateway needs: the
cloud permissions and the certificates ([Deployment](deployment.md)).

## What was verified

| Package | Verified | Not verified yet |
|---|---|---|
| XCOPY | Built and tested for all four runtime identifiers; run on Windows, and on Linux in a container (configuration, health, token, Vault API, upgrade over an earlier extraction). | |
| Windows installer | Built and signed. The helper script's unit tests pass in Windows PowerShell 5.1 and PowerShell 7. The elevated test (install, upgrade, repair, uninstall of the real service) passes on x64 and arm64. | |
| Linux packages and `install.sh` | Built for x64 and arm64. Tested as root in systemd containers on Ubuntu 24.04, Debian 12 and Rocky Linux 9: install, upgrade, reinstall, uninstall, purge, invalid configuration, data-directory refusals, hardening. Also tested on real systemd hosts (Ubuntu, and Fedora 44 with SELinux enforcing): `LoadCredential=`, the unit's sandbox, `keysgateway` commands run by root through `systemd-run`, upgrade and uninstall. | Not tested on RHEL itself. |

## Which package

| You want | Use |
|---|---|
| A service on Windows, with questions and sensible defaults | the [Windows installer](#windows-installer) |
| A service on Debian, Ubuntu, RHEL or a derivative | the [Linux packages](#linux-packages) |
| Any other Linux (for example SUSE), a trial, or a layout you control | the [XCOPY package](#xcopy-package) and the manual steps in [Deployment](deployment.md) |
| A container | the [container image](deployment.md#container-image) |

Every release package is self-contained: the .NET runtime is included, and nothing else needs to be installed. There
is one package per architecture (`x64` or `arm64`).

| File | Contents |
|---|---|
| `keysgateway-<version>-<rid>.zip` or `.tar.gz` | the XCOPY package (`.zip` for Windows, `.tar.gz` for Linux) |
| `KeysGateway-<version>-<rid>-setup.exe` | the Windows installer |
| `keysgateway_<version>-1_<amd64\|arm64>.deb`, `keysgateway-<version>-1.<x86_64\|aarch64>.rpm` | the Linux packages |
| `keysgateway-<version>-linux-<x64\|arm64>-installer.tar.gz` | `install.sh`, `uninstall.sh`, the packages of one architecture and their messages |
| `SHA256SUMS` | the SHA-256 of every file above |
| `SHA256SUMS.asc`, `<deb>.asc` | OpenPGP signatures of `SHA256SUMS` and of each `.deb` (the `.rpm` files are signed in place) |

`<rid>` is `win-x64`, `win-arm64`, `linux-x64` or `linux-arm64`.

The OpenPGP signatures are made with the KeysGateway release signing key, fingerprint
`4E78F7F6E8E8E007EA759C5052DCEAAFB007635F`, which is certified by the Allied Bits master key, fingerprint
`BF632A6C09720E18D8E009B567D0FEEFFDEB44E4`. The public keys are in `setup/keys/` of the repository.
[Verifying a download](security.md#verifying-a-download) shows how to check the keys, `SHA256SUMS.asc`, the checksums
and the packages.

## License keys

The Internal Server and Public Server licenses (see [The license](#the-license)) are backed by a signed **license key**
that you receive from Allied Bits: a text of about 1,200 characters or more, which you can paste as it is (on one line,
in groups, or wrapped over several lines; case, spaces, hyphens and line breaks do not matter) or save in a file.
The Noncommercial and Free Trial licenses need no key.

**KeysGateway only reports the license; it enforces nothing.** The Windows installer and `install.sh` refuse to install
under Internal Server or Public Server without a valid key that covers the build, so that the installation record is
correct. The server then logs at start-up, and again whenever the configuration or the key file changes, which license
it runs under ([events 7300 to 7305](operations.md#logs-and-event-ids)). It never refuses to start, refuses a request,
counts seats or limits a function because of its license, and it does not contact Allied Bits.

| Where the key is | How it gets there |
|---|---|
| Windows installer | `config\license.key` in the configuration folder (`C:\ProgramData\KeysGateway\config`); entered on a page of the wizard or with `/LICENSEKEYFILE=` |
| `install.sh` | `/etc/keysgateway/license.key` (`root:keysgateway`, mode 0640); entered at a prompt or with `--license-key-file` |
| XCOPY package, a package installed directly, a container, a manual installation | a file `license.key` that you place next to `appsettings.json` (the content root), or at the path of [`License:KeyFile`](configuration.md#license) ([Deployment](deployment.md#license-key)) |

The installers manage only `license.key` in the configuration folder and ignore `License:KeyFile`.

Without a key file the server logs this information event: "No license key found. The product may be used only for
evaluation or under a non-commercial license". That is expected for a noncommercial or trial installation. Check a key
at any time with [`license check`](cli.md#license-check): on Linux `sudo keysgateway license check`; on Windows, in
an elevated Command Prompt, `KeysGateway.Server.exe license check --contentRoot "%ProgramData%\KeysGateway\config"`
(without `--contentRoot` the command looks in the current directory and finds no key).

### If a key is refused

Both installers check the key before they change anything, and say why a key is refused. Nothing is installed, and no
key is stored, until a valid key is given.

| Reason shown | Meaning | What to do |
|---|---|---|
| The file cannot be read; no license key was entered; the input is too large | the file is missing, not readable by the installer, empty, or larger than a key can be (32,768 characters, white space included) | give the key file itself, or paste only the key |
| The key is damaged or incomplete | it was not copied completely or correctly | copy the key again from the original, without any surrounding text |
| This version does not support this kind of key | the key uses a format that this build cannot read | use a KeysGateway release that matches the key, or ask Allied Bits |
| The key is not genuine | its digital signature is invalid, or it was not issued by Allied Bits | use the key as you received it |
| The key was withdrawn | the key, or the certificate that signed it, was withdrawn | contact Allied Bits |
| The key is for another product | it was issued for a product other than KeysGateway | use the key for KeysGateway |
| The license type is unknown | the key is for a license type that KeysGateway does not have | contact Allied Bits |
| The key is for another license type | the key is for the Internal Server license and you chose Public Server, or the other way round | choose the license that the key is for |
| The key expired on a date | its term has ended | renew the license |
| The key does not cover this version | the key is for later major versions only, covers major versions up to a limit that this build is above, or covers updates only until a date before this build was released; the message names the restriction with the values of the key and of this build | install a build that the key covers, or get a key that covers this one |

The server's log and `license check` give the same reasons in slightly different words, and name the outcome (`corrupted`,
`unsupported`, `not-genuine`, `withdrawn`, `other-product`, `unknown-type`, `type-mismatch`, `expired`,
`version-not-covered`; for the file itself `unreadable`, `empty`, `too-large`).

A key that is valid but has a grace period, an evaluation flag or a clock problem is accepted; the installer shows the
details (licensee, type, seats, versions, term) before it installs.

## XCOPY package

The package is one folder, `keysgateway-<version>-<rid>/`. Nothing is registered anywhere: copy the folder where you
want it, and delete it to remove the application.

| Item | Contents |
|---|---|
| `KeysGateway.Server` (`.exe` on Windows) and its libraries | the application |
| `config/appsettings.example.json` | every setting, as an example (the package has no `appsettings.json`) |
| `run.cmd` (Windows) or `run.sh` (Linux) | starts the server with `--contentRoot <package folder>/config`, from any directory; the server's exit code is passed through |
| `data/`, `logs/` | empty folders. The server does not create the data folder; it creates a missing log folder ([`Logging:File`](configuration.md#loggingfile)) |
| `docs/` | this user guide, for the version of the package (start with `docs/README.md`) |
| `config/license.key` (you add it) | the license key of an Internal Server or Public Server license; the package has none, and nothing asks for it (see [License keys](#license-keys)) |
| `README.txt`, `build-manifest.json`, `THIRD-PARTY-NOTICES.md` | the short instructions with a link to the guide online, the build identity and the third-party notices |
| `LICENSE.md`, `LICENSE-Commercial-Internal-Server.md`, `LICENSE-Commercial-Public-Server.md` | the license terms: the PolyForm Noncommercial and Free Trial licenses, and the commercial Internal Server and Public Server licenses (see [The license](#the-license)) |

Steps:

1. Unpack the package. On Linux, `tar -xzf` keeps the permissions (directories and programs 0755, other files 0644,
   owner root). Restrict `data/` to the account that runs the server, because it holds key material (`chmod 700 data`).

   On Windows every file inherits the permissions of its folder, and the defaults are not safe: a folder under
   `C:\ProgramData` lets every local user read it and create files in it, and one directly under a drive root lets
   every signed-in user change it. Any local user could then read the private keys and the data, replace the program,
   or add `config\appsettings.Production.json`, which the server loads as configuration (and reloads while it runs).
   A folder that you create first and lock afterwards is not safe either: in the moment between, another user can
   open it, keep it open after the lock, and later move it away and put their own folder in its place. **Before you
   unpack**, create the folder already locked to you and the administrators. Paste this whole block into PowerShell
   (Windows PowerShell 5.1 or PowerShell 7); it stops at the first error:

   ```powershell
   & {
   $ErrorActionPreference = 'Stop'
   $path = 'D:\KeysGateway'
   $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
   if (Test-Path -LiteralPath $path) { throw "$path already exists: choose a new folder." }
   # You, SYSTEM (SY) and the Administrators (BA) get full control (FA), nobody else any access, and nothing is inherited (P).
   $security = New-Object System.Security.AccessControl.DirectorySecurity
   $security.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;$me)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
   $folder = New-Object System.IO.DirectoryInfo $path
   if ($PSVersionTable.PSVersion.Major -ge 6) { [System.IO.FileSystemAclExtensions]::Create($folder, $security) } else { $folder.Create($security) }
   # Create does nothing to a folder or link that someone else created a moment before.
   $owner = (Get-Acl -LiteralPath $path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
   $isLink = (Get-Item -LiteralPath $path -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint
   if ($isLink -or @($me, 'S-1-5-32-544') -notcontains $owner -or (Get-ChildItem -LiteralPath $path -Force)) { throw "$path was created by someone else: delete it and choose a new folder." }
   Write-Host "$path created and locked."
   }
   ```

   The folder has these permissions from the moment it exists, so nobody else can add anything to it, or move or
   replace it. If the block stops because the folder exists, choose a new one: an existing folder may belong to
   someone else. Then unpack the package into this folder, so that every file inherits its permissions. If you have
   already unpacked it elsewhere, copy it in only now. When a service account runs the server, give that account read
   and execute on the package folder and modify on `data` and `logs` (with `icacls`, using full paths), or create the
   folders as in [Run as a Windows service](deployment.md#run-as-a-windows-service). `icacls D:\KeysGateway\config`
   must list no `BUILTIN\Users`, `Authenticated Users` or `Everyone` entry.
2. Create the token pepper, then the configuration. Put the certificates into `config/certs`. Mind the two starting
   points of relative paths:

   - `--out` (of `pepper create` and `config init`) is a path for the command: relative to the **current directory**.
   - The paths that `config init` writes into the configuration (`--data-dir`, `--server-cert`, `--server-key`,
     `--client-ca`, `--pepper-file`, `--log-file`) are written as they are, and the server resolves them against its
     content root, the **`config/` folder**. `config init` prints a note when one of them is relative.

   So run the commands from the package folder, give `--out` with `config/` in front, and the other paths relative to
   `config/` (or absolute). `../data` is the package's data folder:

   ```text
   KeysGateway.Server pepper create --out config/secrets/token-pepper
   KeysGateway.Server config init --out config/appsettings.json --backend development --data-dir ../data \
     --acknowledge-single-copy --server-cert certs/server.pem --server-key certs/server-key.pem \
     --client-ca certs/client-ca.pem --pepper-file secrets/token-pepper
   ```

   `config help` lists the options and the other backends. See [config init](cli.md#config-init).

   On Linux and other Unix systems `pepper create` writes the pepper readable by its owner only.

   On Windows, create these files only in a folder locked as in step 1, so that they inherit its permissions.
3. Check it: `KeysGateway.Server config validate --contentRoot config` ([config validate](cli.md#config-validate)).
4. Start it with `run.cmd` or `./run.sh`. Stop it with Ctrl+C. With the Development backend, set the environment
   variable named in the configuration (`KEYSGATEWAY_DEVELOPMENT_KEY`) to a base64 key of exactly 32 bytes first. That
   backend is for trials only.

Run the administration commands (`pepper create`, `token create`, `config`, `admin`) with `KeysGateway.Server`
directly, not through `run.cmd` or `run.sh`.

**Upgrade.** Unpack the newer package over the folder. The package contains no `config/appsettings.json`, no pepper and
no data, so they are kept; only `config/appsettings.example.json` and the program files are replaced. Stop the server
first, because a running program cannot be replaced.

To run it as a service, follow the manual steps in [Deployment](deployment.md) (the paths differ, the rest is the
same).

## Windows installer

`KeysGateway-<version>-<rid>-setup.exe` needs Windows 10 version 1809 or Windows Server 2019 or later, and
administrator rights. There is an installer for x64 and one for arm64.

### What it installs

| Item | Location |
|---|---|
| Programs | `C:\Program Files\KeysGateway` (you can choose another folder) |
| User guide | `docs\` in the program folder; the last page of setup and the uninstall entry link to the guide online |
| Configuration | `C:\ProgramData\KeysGateway\config\appsettings.json`; `config\secrets\token-pepper`; `config\certs\` |
| Data | `C:\ProgramData\KeysGateway\data` (you can choose another folder) |
| Logs | `C:\ProgramData\KeysGateway\logs`; the installer's own log is `setup.log` there |
| Service | `KeysGateway`, running as the virtual account `NT SERVICE\KeysGateway`, delayed automatic start, restart on failure; only the privileges `SeChangeNotifyPrivilege` and `SeCreateGlobalPrivilege` (no `SeImpersonatePrivilege`) |
| Event Log source | `KeysGateway` (Application log) |
| Firewall rule | `KeysGateway`, for the ports that listen beyond this computer, on Domain and Private networks (Public too with `/FIREWALLPUBLIC`). When every connected network is a Public network, as on many cloud virtual machines, the rule applies to none of them: setup says so on its last page and in `setup.log`. Install with `/FIREWALLPUBLIC` (an upgrade or repair with it also works), or make the network Private |

The configuration points `Logging:File:Path` at `C:\ProgramData\KeysGateway\logs\keysgateway.log`. A service has no
console, so that file is where its Information events, the audit trail included, go. Warnings and errors also go to the
Application log under the Event Log source `KeysGateway`. The file's size limit, the number of old files kept and the
format are set in [`Logging:File`](configuration.md#loggingfile); the source and its level filter in
[`Logging:EventLog`](configuration.md#loggingeventlog).

### The license

Before it copies anything, the installer asks which license applies to your use of KeysGateway, then shows the text
of that license and asks you to accept it:

| Choice | The license shown |
|---|---|
| Noncommercial use | PolyForm Noncommercial License 1.0.0 |
| Commercial evaluation, a free trial of less than 32 days | PolyForm Free Trial License 1.0.0 |
| I have purchased an Internal Server license | KeysGateway Internal Server License Agreement |
| I have purchased a Public Server license | KeysGateway Public Server License Agreement |

There is no default choice. The question is asked on an upgrade or repair too, with the choice of the installed
version selected. The choice is recorded in the installer's log and kept for the next upgrade. All the texts are
installed to the program folder (`LICENSE.md` holds the two PolyForm licenses, `LICENSE-Commercial-Internal-Server.md`
and `LICENSE-Commercial-Public-Server.md` the commercial ones). Choosing the license that applies to you is your
responsibility.

### The license key

With Internal Server or Public Server, a **License key** page follows the license text. Paste the key into the box as
you received it, or choose "Load from file..." (a file of up to 64 KiB; UTF-8, UTF-16 or ANSI text). **Next** checks the
key with the checker of this build before anything is copied: a valid key is accepted, and its details (licensee, type,
seats, versions, term; an evaluation license and a clock that is behind are noted) appear on the last page before
installation. A refused key shows the reason ([If a key is refused](#if-a-key-is-refused)) with three choices:

| Choice | Effect |
|---|---|
| Enter another key | stay on the page |
| Choose another license | back to the license choice, for example when the key is for the other license type |
| Cancel installation | leave setup (it asks to confirm) |

The key is stored as `C:\ProgramData\KeysGateway\config\license.key`, readable by the same accounts as the rest of the
configuration (SYSTEM, Administrators and the service). The text of the key is passed to the checker only through a
file in setup's private temporary folder, never on a command line, and it is not written to `setup.log`; the log
records the outcome and the licensee.

**Upgrade and repair.** When a valid key of the chosen license type is installed, the page offers "Keep the installed
key" (the default) or "Enter a new key". An installed key that does not cover the new build (for example, it covers
major versions up to 1 and the build is version 2) must be replaced: setup says so and asks for a new key.

**Switching the license.** A key that you replace is renamed to `license.key.old` (an older `license.key.old` is
replaced). To move from Internal Server to Public Server, or back, choose the new license and enter the key for it;
the key of the other type is refused as a key for another license type. If you choose Noncommercial or Free Trial while
`license.key` exists, setup asks whether to rename it to `license.key.old` (No returns to the license choice), and
the server then runs without a key.

### The pages

On a first installation, the installer asks, after the usual folder page:

| Page | What you choose |
|---|---|
| Data directory | where the databases are kept. Uninstalling never deletes it |
| Endpoints | enable KMIP, the Vault API or both, and the port of each; the health endpoint (this computer only); whether to open the firewall |
| Key backend | AWS, Azure, local database with an AWS key, local database with an Azure key, or Development (evaluation). The local choices ask you to confirm that the local database is the only copy of the keys |
| AWS or Azure settings | region and KMS key, or key identifier and secrets vault, and how the service signs in to Azure |
| Certificates | whether you have certificates or want setup to generate them for a trial (see [Trial certificates](#trial-certificates)) |
| Certificate files | the server certificate and key, and the client CA files (PEM). You can leave them empty and add them later; the service then does not start yet. You can copy the files into `config\certs` |

An upgrade or repair skips all these pages and keeps what is there.

The installer writes the configuration with `config init`, creates the token pepper with `pepper create --out`, and
runs `config validate`. It starts the service only when the configuration is valid (and you did not clear "Start the
service after installation"). It never overwrites an existing `appsettings.json` or token pepper. After the
installation, add the KMIP client rules and the Vault tokens to `appsettings.json`
([Configuration](configuration.md)), then restart the service.

### Trial certificates

If you have no certificates yet, choose "Generate certificates for a trial" on the Certificates page and give the host
names or IP addresses that clients use to reach this computer (the computer's name is the default). Setup runs
[`cert create`](cli.md#cert-create) into `config\certs` and uses the files in the configuration: `server.pem` and
`server.key` for the gateway, and, when KMIP is enabled, `ca.pem` as the CA of the client certificates. `client.pem`
and `client.key` are for a first KMIP client: copy them to the client together with `ca.pem`, which the client must
trust. The key of the authority is not kept, so no more client certificates can be made with it; for more clients,
use your own certificate authority. These certificates are for trials only. The installer shows the choice only on a
first installation, and a silent installation takes the configuration from `/CONFIG`.

### Evaluation mode

With the Development backend, the installer generates a development key and gives it to the service through the
`Environment` value of the service's registry key. Local users can read that key, so:

- use this backend for trials with throw-away data only; the gateway refuses it in Production mode;
- the installer page says so, and nobody should keep production keys in such an installation;
- if the service is deleted by hand and a repair creates it again, the repair generates a new development key, so
  data from the earlier evaluation no longer opens;
- uninstalling deletes the service, and the development key with it. The data directory is kept, but a later
  installation generates a new key and cannot open that data. The uninstaller says so (and `setup.log` records it,
  without the key).

The token pepper is never given this way: it is a file.

### Silent installation

```text
KeysGateway-<version>-<rid>-setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LANG=de /LOG=C:\Temp\setup-inno.log ^
  /LICENSE=internal /LICENSEKEYFILE=C:\Temp\license.key /DIR="D:\Apps\KeysGateway" /DATADIR="D:\KeysGatewayData" ^
  /CONFIG=C:\Temp\appsettings.json /PEPPERFILE=C:\Temp\token-pepper
```

| Switch | Meaning |
|---|---|
| `/VERYSILENT`, `/SUPPRESSMSGBOXES`, `/NORESTART` | Inno Setup's: no windows, no message boxes, no restart |
| `/LANG=<code>` | the language of the installer (`en` or `de`); see [Localization](localization.md#installer-translations) |
| `/LOG=<file>` | Inno Setup's own log |
| `/LICENSE=<type>` | the license that applies to your use: `noncommercial`, `trial`, `internal` or `public` (the choices of [The license](#the-license)). A silent installation needs it, and giving it means that you accept the terms of that license. An upgrade without it keeps the type of the installed version |
| `/LICENSEKEYFILE=<file>` | the file with the license key, for `/LICENSE=internal` or `public`. It is checked before anything changes and stored as `config\license.key`. A silent installation of one of these licenses fails (exit code 7, the reason in the Inno Setup log) without it, with a missing file or with a refused key. A silent upgrade without it keeps the installed key, and fails in the same way when none is installed or it does not cover the new build. With `noncommercial` or `trial` the switch is not used |
| `/DIR=<folder>` | the program folder. On a first installation it must not exist, be empty, or hold an earlier installation (`KeysGateway.Server.exe`); see [Folder safety](#folder-safety) |
| `/DATADIR=<folder>` | the data folder (default `C:\ProgramData\KeysGateway\data`) |
| `/CONFIG=<file>` | an `appsettings.json` to install |
| `/PEPPERFILE=<file>` | a token pepper file to install |
| `/NOFIREWALL` | do not create the firewall rule |
| `/FIREWALLPUBLIC` | let the firewall rule apply on Public networks too (by default it applies to Domain and Private networks only); an upgrade keeps the choice. Needed for remote clients when the computer is connected to Public networks only, as many cloud virtual machines are (often with a cloud firewall or security group in front) |
| `/NOSTART` | do not start the service |
| `/PURGECONFIG` | at uninstall: also delete the configuration and logs |

The license texts are in the XCOPY package and on GitHub (`LICENSE.md` and the two `LICENSE-Commercial-*.md` files in the repository's root).

`/CONFIG` and `/PEPPERFILE` are copied only when the configuration folder has no `appsettings.json` or `token-pepper`
yet. A silent first installation without `/CONFIG` installs the programs, the pepper and the empty folders, and does
not start the service (exit code 10); `config\appsettings.example.json` shows the settings. Passing only paths keeps
secrets off the command line: never put a pepper or key value in a switch.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | success (with `/NOSTART` also when the service was not started on purpose) |
| 1 to 8 | Inno Setup's own codes (see its documentation). 7 is also used when setup refuses a folder before it copies any file (see [Folder safety](#folder-safety)) and when a silent installation has no valid `/LICENSE=`, or, with `internal` or `public`, no valid license key |
| 10 | installed, but the service was not started: no or invalid configuration, or the service did not start. See `setup.log` |
| 11 | the files were installed, but configuring failed (service, permissions, Event Log source or firewall rule). See `setup.log`, then run setup again |

### Logs

`C:\ProgramData\KeysGateway\logs\setup.log` records every step of the installer, without secret values. The installer
writes it only into a log folder that is not a link and is owned by an administrator. The service writes
`keysgateway.log` in the same folder ([`Logging:File`](configuration.md#loggingfile)). If the service does not start,
also read the Application event log (source `KeysGateway`, [`Logging:EventLog`](configuration.md#loggingeventlog)).

### Folder safety

Any local user can create folders below `C:\ProgramData` or a drive root, so the installer protects its folders before
it copies a file:

- The program folder gets SYSTEM and Administrators full control, and Users and the service read access. The
  configuration, log and data folders are restricted to SYSTEM, Administrators and the service account.
- On a first installation it refuses (exit code 7) a folder that already exists and contains links (junctions,
  symbolic links) or items owned by anyone other than SYSTEM, Administrators, TrustedInstaller or the service. It checks
  again after it has locked the folders.
- On a first installation the program folder must not exist, be empty, or hold `KeysGateway.Server.exe` from an earlier
  installation; any other folder (for example `C:\Tools`) is refused (exit code 7), because setup would replace its
  permissions. An upgrade or repair deletes the old program files (`*.dll`, `*.json`, `*.md`, the programs) only in a
  folder that holds `KeysGateway.Server.exe`.
- The data folder must not exist, be empty, or hold databases from an earlier installation. User profiles, the Windows
  folder, Program Files and other ProgramData folders are refused.
- For a custom program or data folder, every existing parent below the drive root must belong to SYSTEM, Administrators
  or TrustedInstaller, and nobody else may be able to delete, rename, write into or re-permission it. A folder directly
  below `C:\` that an administrator created usually fails this, because it inherits "Authenticated Users: modify". Use
  the defaults, or remove that permission.

### Upgrade, repair and uninstall

| Action | What happens |
|---|---|
| Upgrade (run a newer setup) | stops the service, replaces the programs, keeps the configuration, pepper, data and start type, and starts the service again only if it was running. With Internal Server or Public Server the installed license key is kept if it covers the new build, or replaced ([The license key](#the-license-key)) |
| Repair (run the same setup again) | the same, and re-creates a service that was deleted by hand (stopped) |
| Uninstall | removes the service, the firewall rule, the Event Log source and the programs. It keeps the configuration (the license key with it) and the logs, unless you answer yes to the question (`/PURGECONFIG` when silent); before it deletes them, it ends any process that still runs as the service account, and if one cannot be ended it keeps them and says so in a message (a silent uninstallation writes it to the uninstall log given with `/LOG`). It never deletes the data directory. With an evaluation configuration (Development backend), the development key is deleted with the service, so a later installation cannot open the kept data; the uninstaller says so ([Evaluation mode](#evaluation-mode)) |

An upgrade or repair **resets** the service account (`NT SERVICE\KeysGateway`), the service SID type, the failure
actions and the folder ACLs to the values above. Changes an administrator made to those are lost; the configuration is
not touched. A downgrade is not supported.

## Linux packages

The packages need systemd 248 or later (for `LoadCredential=`) and run on Ubuntu 22.04 or later, Debian 12 or later, and
RHEL, AlmaLinux and Rocky Linux 9 or later. They depend on glibc, libstdc++, libgcc, OpenSSL and zlib, which the
package manager installs. SUSE is not supported: use the XCOPY package. `install.sh` checks the systemd version and
stops with exit code 1 when it is older than 248; the packages themselves do not check it, so installed directly
(`apt install`, `dnf install`) on an older systemd, the unit fails to start.

### What they install

| Path | Contents |
|---|---|
| `/opt/keysgateway/` | the programs, owned by root |
| `/usr/bin/keysgateway` | a wrapper for the command line (see below) |
| `/usr/lib/systemd/system/keysgateway.service` | the unit |
| `/usr/share/doc/keysgateway/` | the license texts, notices, `appsettings.example.json`; this user guide in `guide/` |
| `/etc/keysgateway/` | the configuration (`root:keysgateway` 0750); `secrets/` (root 0700); `certs/` (`root:keysgateway` 0750) |
| `/var/lib/keysgateway/` | the data (`keysgateway` 0700) |

The package creates the system user and group `keysgateway`. The service runs as that user, with the pepper given
through `LoadCredential=` (so the pepper file stays readable by root only) and with systemd's sandboxing (no new
privileges, no capabilities, a private `/tmp` and `/dev`, a read-only file system except the data directory, only its
own processes in `/proc`, no namespaces, realtime scheduling or set-user-ID files, and system calls limited to systemd's
`@system-service` set). It cannot listen on ports below 1024. The unit does not start while `/etc/keysgateway/appsettings.json` or
`/etc/keysgateway/secrets/token-pepper` is missing. A configuration made only of environment variables (as in a
container) is not possible with this unit.

Nothing under `/etc/keysgateway` or `/var/lib/keysgateway` belongs to the package: upgrades never touch them, and
removal and purge keep them and print where they are.

### install.sh

The installer bundle holds `install.sh`, `uninstall.sh`, the packages of one architecture and the messages.
[Verify the download](security.md#verifying-a-download) first, then unpack it in a directory that only root can write
to, because root runs the scripts from there:

```sh
gpg --verify SHA256SUMS.asc SHA256SUMS      # after importing and checking the release key
sha256sum --ignore-missing -c SHA256SUMS
sudo install -d -m 0700 /root/keysgateway-installer
sudo tar -xzf keysgateway-<version>-linux-x64-installer.tar.gz -C /root/keysgateway-installer
cd /root/keysgateway-installer
sudo ./install.sh
```

```text
./install.sh [--silent] [--license <type>] [--license-key-file <file|->] [--lang <ll[_CC]>] [--data-dir <dir>] [--config <file>] [--pepper-file <file>] [--no-start] [--no-deps] [--upgrade]
```

| Flag | Meaning |
|---|---|
| `--silent` | ask no questions (needs `--license`) |
| `--license <type>` | the license that applies to your use: `noncommercial`, `trial`, `internal` or `public`. Without it the script asks, shows the text of the license (`licenses/<type>.txt` in the bundle) and asks you to accept it. With it, no question is asked, and giving it means that you accept the terms of that license. `--silent` and `--upgrade` need it. The choices are those of [The license](#the-license) |
| `--license-key-file <file>` | the file with the license key (`-` reads the key from standard input), for `--license internal` or `public`. It is checked before the package is installed and stored as `/etc/keysgateway/license.key`. A first `--silent` installation needs it (exit code 2 without it); a refused key or a missing file stops the script (exit code 1) with nothing changed. With `--silent` or `--upgrade` and no `--license-key-file`, the installed key is used, and must cover the new build. Ignored with `noncommercial` or `trial` |
| `--lang <ll[_CC]>` | the language of the messages (default: `LC_ALL`, `LC_MESSAGES` or `LANG`; a missing translation is shown in English) |
| `--data-dir <dir>` | the data directory (first installation only) |
| `--config <file>` | an `appsettings.json` to install instead of asking questions (first installation only) |
| `--pepper-file <file>` | a token pepper file to copy (root 0600) instead of creating one |
| `--no-start` | enable the service but do not start it |
| `--no-deps` | do not let the package manager fetch dependencies; a missing one is named. The license check needs OpenSSL (see [The license key](#the-license-key-on-linux)): with `--no-deps` and no OpenSSL library installed, the script stops and names the package to install |
| `--upgrade` | refuse to run when KeysGateway is not installed; never ask questions (needs `--license`) |

The script needs bash 4 or later, root, apt with dpkg (Debian, Ubuntu) or dnf or yum with rpm (RHEL and derivatives). It checks the package
against `SHA256SUMS`, installs it with the package manager, and then:

- **First installation** (no `/etc/keysgateway/appsettings.json`): it asks the same questions as the Windows installer
  (data directory, endpoints, backend, certificates, whether to start; for the certificates it also offers to generate
  trial certificates with [`cert create`](cli.md#cert-create) into `/etc/keysgateway/certs`: the server certificate, its
  key and `ca.pem` are readable by the service, `client.pem` and `client.key` stay root-only for a first KMIP client,
  and the key of the authority is not kept), writes the configuration with `config init`,
  creates the pepper (or copies yours), validates the configuration, and enables and starts the service. With
  `--silent` and no `--config` it installs the package and the pepper and leaves the service stopped (exit code 10).
- **Upgrade or reinstallation** (the configuration exists): it keeps the configuration, pepper, data and, when it covers the new build, the license key. `--config` and
  `--data-dir` are ignored with a message. The service keeps its state: it is restarted only if it was running, so a
  stopped or disabled service stays so. An older version than the installed one is refused.

#### The license key on Linux

With `internal` or `public`, the script asks for the key before it installs the package (without `--license-key-file`,
and on a terminal):

- If an installed `/etc/keysgateway/license.key` covers this build, it offers to keep it (the default is yes).
- Otherwise it shows a menu: 1) the path of a key file, 2) paste the key (finish with an empty line or Ctrl-D), 3) back
  to the license choice, 4) cancel.

A refused key prints the reason ([If a key is refused](#if-a-key-is-refused)) and offers: enter another key, back to the
license choice, or cancel (exit code 1, nothing changed). The input goes only to a file in a private temporary
directory that is deleted when the script ends, never to a command line or to `/var/log/keysgateway-install.log`,
which records the outcome and the licensee.

The checker is a small program of the bundle (`bin/keysgateway-license-check`, covered by `SHA256SUMS`). It needs the
OpenSSL library, which the package depends on but which may not be installed yet; before the first check the script
installs the missing libraries with the package manager (with `--no-deps` it stops and names the package instead). A
checker that cannot run at all is reported as such, not as a refused key.

After the package is installed, the key is stored as `/etc/keysgateway/license.key` (`root:keysgateway`, mode 0640; a
link or other non-regular file at that name is refused before anything is installed). A key that you replace is
renamed to `license.key.old` (an older one is replaced). If you choose Noncommercial or Free Trial while a key is
installed, the script asks whether to rename it to `license.key.old` (no returns to the license choice); `--silent` and
`--upgrade` rename it without asking and log it. The running service notices the new file and checks it again; there is
no need to restart it.

A data directory other than `/var/lib/keysgateway` must be an absolute path outside the system directories, `/home`,
`/root` and `/tmp`. Every existing parent must belong to root and be writable by no one else, and an existing directory
must be empty or hold only KeysGateway databases. The script creates it for the service user and writes the drop-in
`/etc/systemd/system/keysgateway.service.d/data-dir.conf`, which gives the service write access to it.

With the Development backend, `install.sh` writes a random development key to
`/etc/keysgateway/secrets/development.env` (root 0600) and the drop-in `development-key.conf`, which gives it to the
service. It is not for production keys. The key never appears on a command line or in a log.

The script warns when a certificate file is under `/root`, `/home`, `/tmp` or `/var/tmp` (the service cannot see
these) or when the service user cannot read it, and when a `--pepper-file` is readable by other users (delete it after
the installation).

| Exit code | Meaning |
|---|---|
| 0 | installed, and the service started (or kept its state on an upgrade, or `--no-start`) |
| 1 | failure: not root, no systemd, wrong machine type, unsupported package manager, checksum, dependencies, unusable data directory, a refused or missing license key, ... |
| 2 | usage error (also: questions without a terminal and without `--silent`, `--silent` or `--upgrade` without `--license`, and `--silent` with `internal` or `public` and no key to use) |
| 10 | installed, but the service was not started: no or invalid configuration, or the service did not start or stopped again |

Commands and outcomes (never secret values) are appended to `/var/log/keysgateway-install.log` (root 0600). Problems of
the configuration also go to the journal as `keysgateway-install`.

### The keysgateway command

`/usr/bin/keysgateway` runs `KeysGateway.Server` with `--contentRoot /etc/keysgateway`. Run by root, `admin ...` (which
opens the data) and `config validate` (offline, but it should check what the service user can read) run as the service
user through `systemd-run`, with the pepper given as a credential, so the files they create belong to the service.
Without systemd they are refused for root: run them as the `keysgateway` user. `token create` and `kmip-credential
create` run as root use `--pepper-file /etc/keysgateway/secrets/token-pepper` when you name no pepper. `pepper create`,
`config init` and `config help` pass through unchanged, except that a configuration root writes with `config init` into
`/etc/keysgateway` (also with `--force`) is given to the service group (`root:keysgateway` 0640), as `install.sh` does.
A pepper written by `pepper create` stays root 0600: systemd reads it for the service.

### Installing the package without install.sh

The recommended way is `install.sh`. A package installed directly never asks for a license key and never checks one: for
an Internal Server or Public Server license, put the key in place yourself (see below). When you install the package directly (`apt install ./keysgateway_*.deb`,
`dnf install ./keysgateway-*.rpm`), the service is enabled but not started, and the package prints these steps:

```sh
sudo keysgateway pepper create --out /etc/keysgateway/secrets/token-pepper
sudo keysgateway config init --out /etc/keysgateway/appsettings.json ...   # options: keysgateway config help
sudo keysgateway config validate
sudo systemctl start keysgateway
```

For a purchased license, also place the key before you start the service, readable by the service group:

```sh
sudo install -o root -g keysgateway -m 0640 <path-to-key-file> /etc/keysgateway/license.key
sudo keysgateway license check
```

The packages do not check the systemd version (`install.sh` does). With the Development backend, give the service its
key yourself (`install.sh` writes `/etc/keysgateway/secrets/development.env` and a drop-in for it).

The `systemd-run` unit gets the development key of an evaluation configuration, but not the rest of the service's
environment. Do not keep cloud credentials only in `Environment=` lines of a drop-in: use the machine's identity (an EC2
instance profile, an Azure managed identity), or the AWS shared files in the service user's home directory
(`/var/lib/keysgateway/.aws/`), or a certificate file named in the configuration.

### Uninstall

```sh
sudo ./uninstall.sh [--silent] [--purge-config] [--lang <ll[_CC]>]
```

It stops and disables the service and removes the package. It keeps `/etc/keysgateway` (so a reinstallation finds its
configuration), `/var/lib/keysgateway` and the system user. With `--purge-config` it also deletes `/etc/keysgateway`
(configuration, certificates, token pepper, license key) and the two drop-ins that `install.sh` wrote. **It never deletes the data
directory**: the script prints where it is. Without `--silent` it asks first, and when you did not give `--purge-config` it also asks whether to delete the
configuration. You can also remove the package directly
(`apt remove`, `dnf remove`); the effect on the configuration and data is the same.

`uninstall.sh` needs bash 4 or later and root. Exit codes: 0 removed (also when it was not installed), 1 failure, 2
usage error.
