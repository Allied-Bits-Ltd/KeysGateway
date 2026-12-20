KeysGateway (self-contained package)
====================================

This folder is the whole application: the .NET runtime is included, nothing needs to be installed, and the files are
not registered anywhere. Copy the folder where you want it, or delete it to remove the application. To upgrade, unpack
a newer package over this folder; config\ and your data directory are not touched, because the package contains
neither (only config\appsettings.example.json is replaced); data and logs are empty folders in the package.

Get started
-----------
1. Create the token pepper and the configuration. The package has an empty data folder (SQLite databases and
   backups) and an empty logs folder; the server does not create them. Restrict access to data to the account that
   runs the server, because it holds key material (on Linux, chmod 700 data). Put the certificates into config/certs
   and the token pepper into config/secrets.

   Two kinds of paths, two starting points:
   - --out (of pepper create and config init) is a path for the command: relative to the current directory.
   - The paths written into the configuration (--data-dir, --server-cert, --server-key, --client-ca, --pepper-file,
     --log-file) are written as they are, and the server resolves them against the config folder (its content root).
   So run the commands from the package folder, give --out with config/ in front, and the other paths relative to
   config/ (or absolute). For a first trial with throw-away data (the Development backend):

     KeysGateway.Server pepper create --out config/secrets/token-pepper
     KeysGateway.Server config init --out config/appsettings.json --backend development --data-dir ../data
         --acknowledge-single-copy --server-cert certs/server.pem --server-key certs/server-key.pem
         --client-ca certs/client-ca.pem --pepper-file secrets/token-pepper

   ../data is the data folder of the package; use absolute paths to keep the data outside the package folder.
   "KeysGateway.Server config help" lists all options and the other backends; config/appsettings.example.json shows
   every setting.

   The token pepper protects every token and KMIP credential. On Linux and other Unix systems, pepper create writes
   it readable by its owner only.

   On Windows every file inherits the permissions of its folder, and the defaults are not safe: a folder unpacked
   under C:\ProgramData lets every local user read it and create files in it, and one unpacked directly under a drive
   root (such as D:\KeysGateway) lets every signed-in user change it. Any local user could then read the private keys
   and the data, replace the program, or add config\appsettings.Production.json, which the server loads as
   configuration (and reloads while it runs). A folder that you create first and lock afterwards is not safe either:
   in the moment between, another user can open it, keep it open, and later replace it with their own. So create the
   folder already locked to you and the administrators before you unpack into it. Paste this whole block into
   PowerShell (Windows PowerShell 5.1 or PowerShell 7); it stops at the first error:

     & {
     $ErrorActionPreference = 'Stop'
     $path = 'D:\KeysGateway'
     $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
     if (Test-Path -LiteralPath $path) { throw "$path already exists: choose a new folder." }
     # You, SYSTEM (SY) and the Administrators (BA) get full control (FA), nobody else any access, nothing is inherited (P).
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

   If the block stops because the folder exists, choose a new one. Then unpack the package into the folder; if you
   have already unpacked it elsewhere, copy it in only now. Every file then inherits the folder's permissions.
   When a service account runs the server instead, grant that account read and execute on the package folder and
   modify on data and logs (icacls with full paths). Check with "icacls D:\KeysGateway\config": no BUILTIN\Users,
   Authenticated Users or Everyone entry may remain.

2. Check it:    run config validate with the configuration folder as the content root:
                  KeysGateway.Server config validate --contentRoot config

3. Start it:    run.cmd (Windows) or ./run.sh (Linux). Both can be started from any directory and pass the exit code of
                the server through. Stop it with Ctrl+C.

   With the Development backend, set the environment variable named in the configuration (KEYSGATEWAY_DEVELOPMENT_KEY)
   to a base64 key of exactly 32 bytes before the start. The Development backend is for trials only.

Administration commands (pepper create, token create, config, admin) are run with KeysGateway.Server (.exe on
Windows) directly, not through run.cmd or run.sh.

On Linux, make sure KeysGateway.Server and run.sh are executable (the .tar.gz keeps the permissions).

The user guide is in the docs folder; start with docs/README.md (Installation, Configuration, Operations,
Troubleshooting and more). The same guide for this version is online at
@GUIDE_URL@

License key: with a purchased Internal Server or Public Server license, put the key you received from Allied Bits
into config/license.key (next to appsettings.json; a text file, the key may be pasted as it is). The server then logs
which license it runs under at start-up and whenever the file changes; without the file it logs that no license key was
found. Nothing is enforced and the server always starts. Check the file with:
  KeysGateway.Server license check --contentRoot config
Noncommercial use and the free trial need no key.

The license terms depend on how you use KeysGateway:
  LICENSE.md                             PolyForm Noncommercial License (noncommercial use) and PolyForm Free
                                         Trial License (commercial evaluation for less than 32 days)
  LICENSE-Commercial-Internal-Server.md  Internal Server license, once you have purchased it
  LICENSE-Commercial-Public-Server.md    Public Server license, once you have purchased it
THIRD-PARTY-NOTICES.md lists the third-party components; build-manifest.json identifies this build.
