<#
.SYNOPSIS
    Service, permission and configuration steps of the KeysGateway Windows installer (Windows PowerShell 5.1).
.DESCRIPTION
    The installer (KeysGateway.iss) calls this script; it is installed to <InstallDir>\setup; the installer runs a copy
    from its own temporary folder, the uninstaller the installed file. Actions:
      Prepare    before any file is copied: on a fresh installation (-Fresh) refuses folders that existed before and
                 hold links (reparse points) or items not owned by SYSTEM, Administrators, TrustedInstaller or the
                 service, a non-empty installation folder that holds no KeysGateway.Server.exe, and a non-empty data
                 folder that holds no database; then creates or protects the installation, configuration, log and
                 data folders and stops the service; exit 0, or 2 (refused/failed)
      Stop       stops the KeysGateway service (if it exists and runs); exit 0, or 2 when it cannot be stopped
      Configure  creates or updates the service, sets the folder permissions, registers the Event Log source, stores
                 the licence key (-LicenseKeyFile) or renames an installed one to license.key.old (-RetireLicenseKey),
                 places the token pepper and the configuration (never overwriting either), sets the development key of an
                 evaluation configuration, sets the firewall rule and validates the configuration;
                 exit 0 = valid, 1 = installed but the configuration is missing or invalid, 2 = failed
      Start      starts the service and checks that it keeps running; exit 0, or 1 when it did not start
      Remove     stops and deletes the service, removes the firewall rule and the Event Log source; reports when the
                 deleted service held the development key of an evaluation configuration (message DevelopmentKeyRemoved)
      Purge      stops the service, ends every process of the service account, then deletes the configuration and
                 log folders (never the data folder; links inside them are deleted themselves, never followed); when
                 such a process cannot be ended nothing is deleted (message PurgeBusy)
    Every step is written to <LogDir>\setup.log. The installer shows the results from -MessageFile: one line per
    message, "Id|argument|...", which it maps to its translated WinHelper<Id> texts.
    No secret value is passed on a command line, written to a log or to a temporary file. Inputs are paths only.
    Dot-sourcing the script without -Action only defines the functions (for the tests).
#>
[CmdletBinding()]
param(
    [ValidateSet('', 'Prepare', 'Stop', 'Configure', 'Start', 'Remove', 'Purge')]
    [string] $Action = '',
    [string] $InstallDir,
    [string] $ConfigDir,
    [string] $DataDir,
    [string] $LogDir,
    # An existing appsettings.json to install (only when the configuration folder has none).
    [string] $ConfigFile,
    # An existing token pepper file to install (only when the configuration folder has none).
    [string] $PepperFile,
    # Create or update the inbound firewall rule for the enabled ports (Domain and Private network profiles).
    [switch] $Firewall,
    # With -Firewall: the rule also applies to the Public profile.
    [switch] $FirewallPublic,
    # A file with the 'config init' arguments chosen in the installer, one per line (no secret); deleted afterwards.
    [string] $InitArgsFile,
    # Copy the certificate files named in the init arguments into <ConfigDir>\certs.
    [switch] $CopyCertificates,
    # Make certificates for a trial first (keysgateway cert create into <ConfigDir>\certs) and use them in the configuration:
    # a certificate authority, a server certificate for -CertificateHosts (comma separated) and a client certificate.
    [switch] $GenerateCertificates,
    [string] $CertificateHosts,
    # Configure: the licence key to store as <ConfigDir>\license.key (a file that the installer checked; never a key on
    # the command line). A different installed key is renamed to license.key.old first.
    [string] $LicenseKeyFile,
    # Configure: rename an installed <ConfigDir>\license.key to license.key.old (a licence without a key was chosen).
    [switch] $RetireLicenseKey,
    # A fresh installation (no earlier installation registered): Prepare checks for planted folders.
    [switch] $Fresh,
    [string] $MessageFile
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:ServiceName = 'KeysGateway'
$script:ServiceAccount = 'NT SERVICE\KeysGateway'
$script:EventSource = 'KeysGateway'
$script:FirewallRule = 'KeysGateway'
$script:ServerExe = 'KeysGateway.Server.exe'
$script:PepperName = 'token-pepper'
# The default development key variable of 'config init' (StarterConfiguration.DevelopmentKeyVariable).
$script:DevelopmentKeyVariable = 'KEYSGATEWAY_DEVELOPMENT_KEY'
$script:SidSystem = 'S-1-5-18'
$script:SidAdministrators = 'S-1-5-32-544'
$script:SidUsers = 'S-1-5-32-545'
$script:SidTrustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$script:Messages = New-Object System.Collections.Generic.List[string]
$script:LogFile = $null
$script:LogStream = $null
$script:LogBuffer = New-Object System.Collections.Generic.List[string]
# The privileges the service keeps (sc.exe privs; every other privilege of the service account is removed from its
# token when it starts). SeChangeNotifyPrivilege (bypass traverse checking) is needed to open files below folders the
# service cannot list and is always granted; SeCreateGlobalPrivilege lets the runtime and the Windows libraries it uses
# create named objects in the global namespace. Kestrel, the cloud SDKs, SQLite, the Event Log and TLS with a
# certificate store or PEM key need nothing else; in particular SeImpersonatePrivilege, SeAssignPrimaryTokenPrivilege,
# SeIncreaseQuotaPrivilege and SeAuditPrivilege are removed.
$script:ServicePrivileges = @('SeChangeNotifyPrivilege', 'SeCreateGlobalPrivilege')

# --------------------------------------------------------------------------------------------- pure helpers (tested)

function ConvertTo-KgArgument([string] $Value) {
    <# Quotes one argument for a Windows command line (the rules of CommandLineToArgvW and the C runtime). #>
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') { return $Value }
    $builder = New-Object System.Text.StringBuilder
    [void] $builder.Append('"')
    $backslashes = 0
    foreach ($c in $Value.ToCharArray()) {
        if ($c -eq '\') { $backslashes++; continue }
        if ($c -eq '"') {
            [void] $builder.Append('\', 2 * $backslashes + 1)
            [void] $builder.Append('"')
        }
        else {
            if ($backslashes -gt 0) { [void] $builder.Append('\', $backslashes) }
            [void] $builder.Append($c)
        }
        $backslashes = 0
    }
    if ($backslashes -gt 0) { [void] $builder.Append('\', 2 * $backslashes) }
    [void] $builder.Append('"')
    return $builder.ToString()
}

function ConvertTo-KgCommandLine([string[]] $Arguments) {
    return (@($Arguments | ForEach-Object { ConvertTo-KgArgument $_ }) -join ' ')
}

function Get-KgServiceBinaryPath([string] $InstallDir, [string] $ConfigDir) {
    <# The service command line: "<app>\KeysGateway.Server.exe" --contentRoot "<config>". #>
    $exe = Join-Path $InstallDir.TrimEnd('\') $script:ServerExe
    return '"' + $exe + '" --contentRoot "' + $ConfigDir.TrimEnd('\') + '"'
}

function Get-KgServiceSidFor([string] $Name) {
    <# The service SID (NT SERVICE\<name>) as Windows derives it: S-1-5-80 and the SHA-1 of the upper-case name. It is
       known before the service exists. #>
    $sha = [System.Security.Cryptography.SHA1]::Create()
    try { $hash = $sha.ComputeHash([System.Text.Encoding]::Unicode.GetBytes($Name.ToUpperInvariant())) } finally { $sha.Dispose() }
    $parts = for ($i = 0; $i -lt 20; $i += 4) { [BitConverter]::ToUInt32($hash, $i) }
    return 'S-1-5-80-' + ($parts -join '-')
}

function Get-KgAclSpec([ValidateSet('app', 'root', 'config', 'data', 'logs')][string] $Kind, [string] $ServiceSid) {
    <#
    The access rules of an installer folder (design: inheritance removed; SYSTEM and Administrators full control;
    the service account read on config, modify on data and logs; nobody else). The root folder
    (ProgramData\KeysGateway) gets the same owners and read access for the service account. The installation folder
    (binaries and this script, which run elevated) is writable by SYSTEM and Administrators only, readable by Users
    and the service.
    #>
    $serviceRights = switch ($Kind) {
        'app' { 'ReadAndExecute' }
        'root' { 'ReadAndExecute' }
        'config' { 'ReadAndExecute' }
        'data' { 'Modify' }
        'logs' { 'Modify' }
    }
    $rules = @(
        [pscustomobject]@{ Sid = $script:SidSystem; Rights = 'FullControl' },
        [pscustomobject]@{ Sid = $script:SidAdministrators; Rights = 'FullControl' })
    if ($Kind -eq 'app') { $rules += [pscustomobject]@{ Sid = $script:SidUsers; Rights = 'ReadAndExecute' } }
    $rules += [pscustomobject]@{ Sid = $ServiceSid; Rights = $serviceRights }
    return $rules
}

function Get-KgAncestorSpec {
    <# The ACL of a parent folder the installer has to create (for a custom installation or data folder). #>
    return @(
        [pscustomobject]@{ Sid = $script:SidSystem; Rights = 'FullControl' },
        [pscustomobject]@{ Sid = $script:SidAdministrators; Rights = 'FullControl' },
        [pscustomobject]@{ Sid = $script:SidUsers; Rights = 'ReadAndExecute' })
}

function Test-KgPathInside([string] $Path, [string] $Folder) {
    <# True when Path is Folder or inside it (full paths, case-insensitive). #>
    if (-not $Path -or -not $Folder) { return $false }
    $p = [System.IO.Path]::GetFullPath($Path).TrimEnd('\') + '\'
    $f = [System.IO.Path]::GetFullPath($Folder).TrimEnd('\') + '\'
    return $p.StartsWith($f, [StringComparison]::OrdinalIgnoreCase)
}

function Test-KgSafeDirectory([string] $Path, [string[]] $Allowed = @()) {
    <#
    Returns $null when the folder may get the installer's permissions, otherwise the reason. Refused: relative paths,
    drive roots, UNC paths, the Windows folder, the Program Files and ProgramData roots, the users folder and every
    user profile, ProgramData subfolders other than ProgramData\KeysGateway, and Program Files subfolders unless the
    folder is (or is inside) one of the Allowed folders.
    #>
    if ([string]::IsNullOrWhiteSpace($Path)) { return 'the path is empty' }
    if ($Path.StartsWith('\\')) { return 'network (UNC) paths are not supported' }
    if ($Path -notmatch '^[A-Za-z]:\\') { return 'the path is not absolute' }
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ($full -match '^[A-Za-z]:$') { return 'a drive root cannot be used' }
    $denied = @()
    foreach ($variable in 'SystemRoot', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'ProgramData', 'PUBLIC') {
        $value = [Environment]::GetEnvironmentVariable($variable)
        if ($value) { $denied += $value.TrimEnd('\') }
    }
    $users = [Environment]::GetEnvironmentVariable('PUBLIC')
    if ($users) { $denied += (Split-Path -Parent $users.TrimEnd('\')) }
    foreach ($d in $denied) {
        if ($full -ieq $d) { return "'$d' itself cannot be used" }
    }
    $windows = [Environment]::GetEnvironmentVariable('SystemRoot')
    if ($windows -and (Test-KgPathInside $full $windows)) { return 'a folder inside the Windows folder cannot be used' }
    if ($users -and (Test-KgPathInside $full (Split-Path -Parent $users.TrimEnd('\')))) { return 'a folder inside the users folder cannot be used' }
    foreach ($a in $Allowed) { if ($a -and (Test-KgPathInside $full $a)) { return $null } }
    $programData = [Environment]::GetEnvironmentVariable('ProgramData')
    if ($programData -and (Test-KgPathInside $full $programData) -and -not (Test-KgPathInside $full (Join-Path $programData 'KeysGateway'))) {
        return 'a ProgramData folder other than ProgramData\KeysGateway cannot be used'
    }
    foreach ($variable in 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432') {
        $value = [Environment]::GetEnvironmentVariable($variable)
        if ($value -and (Test-KgPathInside $full $value)) { return 'a folder inside Program Files cannot be used' }
    }
    return $null
}

function Get-KgOwnerSid([System.IO.FileSystemInfo] $Item) {
    $sections = [System.Security.AccessControl.AccessControlSections]::Owner
    if ($Item.PSObject.Methods['GetAccessControl']) { $security = $Item.GetAccessControl($sections) }
    elseif ($Item -is [System.IO.DirectoryInfo]) { $security = [System.IO.FileSystemAclExtensions]::GetAccessControl([System.IO.DirectoryInfo] $Item, $sections) }
    else { $security = [System.IO.FileSystemAclExtensions]::GetAccessControl([System.IO.FileInfo] $Item, $sections) }
    return $security.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
}

function Get-KgItemAttributes([string] $Path) {
    <# The attributes of the item itself (a link is not followed, so a dangling junction is found); $null when there is
       no item. #>
    if (-not $Path) { return $null }
    try { return [System.IO.File]::GetAttributes($Path) } catch { return $null }
}

function Test-KgIsLink($Attributes) {
    return ($null -ne $Attributes -and ($Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Get-KgUntrustedItems([string] $Path, [string[]] $TrustedOwners) {
    <#
    Walks a folder without following links and returns the items that are links (reparse points: junctions, symbolic
    links, mount points) or, when TrustedOwners is given, owned by anybody else. A folder that cannot be listed counts
    as untrusted. Each result has Path and Reason ('link', 'owner <sid>' or 'unreadable').
    #>
    $result = New-Object System.Collections.Generic.List[object]
    $attributes = Get-KgItemAttributes $Path
    if ($null -eq $attributes) { return }
    $stack = New-Object System.Collections.Generic.Stack[System.IO.FileSystemInfo]
    if (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0) { $stack.Push((New-Object System.IO.DirectoryInfo($Path))) }
    else { $stack.Push((New-Object System.IO.FileInfo($Path))) }
    while ($stack.Count -gt 0) {
        $item = $stack.Pop()
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            $result.Add([pscustomobject]@{ Path = $item.FullName; Reason = 'link' })
            continue
        }
        if ($TrustedOwners) {
            try {
                $owner = Get-KgOwnerSid $item
                if ($TrustedOwners -notcontains $owner) { $result.Add([pscustomobject]@{ Path = $item.FullName; Reason = "owner $owner" }) }
            }
            catch { $result.Add([pscustomobject]@{ Path = $item.FullName; Reason = 'unreadable' }) }
        }
        if ($item -is [System.IO.DirectoryInfo]) {
            try { $children = $item.GetFileSystemInfos() }
            catch { $result.Add([pscustomobject]@{ Path = $item.FullName; Reason = 'unreadable' }); continue }
            foreach ($child in $children) { $stack.Push($child) }
        }
    }
    return $result.ToArray()
}

# Rights on an ancestor folder that let its holder rename or replace what is below it.
$script:DangerousAncestorRights = 0x10000 -bor 0x40 -bor 0x2 -bor 0x4 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
# Delete, DeleteSubdirectoriesAndFiles, WriteData/CreateFiles, AppendData/CreateDirectories, ChangePermissions,
# TakeOwnership, GENERIC_ALL, GENERIC_WRITE.

function Get-KgAncestorProblems {
    <#
    Checks the existing ancestors of a folder, between the volume root (or the Below folder) and the folder, both
    excluded: each must be owned by a trusted SID and grant nobody else rights to delete, rename, write into, re-permission
    or take it over (otherwise that user could rename the ancestor away and put their own folder in its place). Inherit-
    only and deny entries are ignored; CREATOR OWNER is allowed. Missing ancestors are not problems: the installer creates
    them protected. Returns objects with Path and Reason.
    #>
    param([string] $Path, [string[]] $TrustedSids, [string] $Below)
    $result = New-Object System.Collections.Generic.List[object]
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    $volume = [System.IO.Path]::GetPathRoot($full).TrimEnd('\')
    $allowed = @($TrustedSids) + @('S-1-3-0')
    $current = Split-Path -Parent $full
    while ($current -and $current.TrimEnd('\') -ne $volume) {
        if ($Below -and -not ((Test-KgPathInside $current $Below) -and ($current.TrimEnd('\') -ne ([System.IO.Path]::GetFullPath($Below).TrimEnd('\'))))) { break }
        $attributes = Get-KgItemAttributes $current
        if ($null -ne $attributes) {
            if (Test-KgIsLink $attributes) { $result.Add([pscustomobject]@{ Path = $current; Reason = 'link' }) }
            else {
                try {
                    $info = New-Object System.IO.DirectoryInfo($current)
                    $sections = [System.Security.AccessControl.AccessControlSections] 'Owner, Access'
                    if ($info.PSObject.Methods['GetAccessControl']) { $security = $info.GetAccessControl($sections) }
                    else { $security = [System.IO.FileSystemAclExtensions]::GetAccessControl($info, $sections) }
                    $owner = $security.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
                    if ($TrustedSids -notcontains $owner) { $result.Add([pscustomobject]@{ Path = $current; Reason = "owner $owner" }) }
                    foreach ($ace in $security.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                        if ($ace.AccessControlType -ne 'Allow') { continue }
                        if (($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
                        $sid = $ace.IdentityReference.Value
                        if ($allowed -contains $sid) { continue }
                        if (([int] $ace.FileSystemRights -band $script:DangerousAncestorRights) -ne 0) {
                            $result.Add([pscustomobject]@{ Path = $current; Reason = "rights $sid $($ace.FileSystemRights)" })
                        }
                    }
                }
                catch { $result.Add([pscustomobject]@{ Path = $current; Reason = 'unreadable' }) }
            }
        }
        $current = Split-Path -Parent $current
    }
    return $result.ToArray()
}

function Test-KgDataDirectoryUsable([string] $Path) {
    <# A fresh installation may use a data folder that does not exist, is empty, or holds a KeysGateway database (a .db
       file at its top, kept from an earlier installation). #>
    if ($null -eq (Get-KgItemAttributes $Path)) { return $true }
    $children = @(Get-ChildItem -LiteralPath $Path -Force)
    if ($children.Count -eq 0) { return $true }
    return (@($children | Where-Object { -not $_.PSIsContainer -and $_.Name -like '*.db' }).Count -gt 0)
}

function Test-KgInstallDirUsable([string] $Path) {
    <# A fresh installation may use an installation folder that does not exist, is empty, or holds KeysGateway.Server.exe
       (left by an earlier installation). Any other folder (for example /DIR=C:\Tools) is refused: setup would replace
       its permissions and an upgrade would delete its .dll, .json and .md files and its docs folder. #>
    if ($null -eq (Get-KgItemAttributes $Path)) { return $true }
    $children = @(Get-ChildItem -LiteralPath $Path -Force)
    if ($children.Count -eq 0) { return $true }
    return (@($children | Where-Object { -not $_.PSIsContainer -and $_.Name -eq $script:ServerExe }).Count -gt 0)
}

# Options the installer may pass to 'config init'; the script adds --out, --data-dir, --pepper-file and --log-file.
$script:InitValueOptions = @('--backend', '--mode', '--aws-region', '--aws-kms-key', '--aws-prefix', '--azure-key-id',
    '--azure-secrets-vault', '--azure-credential', '--azure-tenant-id', '--azure-client-id', '--azure-certificate',
    '--namespace', '--kmip-port', '--vault-port', '--health-port', '--server-cert', '--server-key', '--client-ca')
$script:InitFlagOptions = @('--acknowledge-single-copy', '--no-kmip', '--no-vault', '--no-health')
$script:InitFileOptions = @('--server-cert', '--server-key', '--client-ca', '--azure-certificate')

function Get-KgInitArguments {
    <#
    Builds the 'config init' arguments from the installer's choices. Returns Arguments (string[]) and Copies (Source,
    Destination) for the certificate files that are copied into <ConfigDir>\certs. Unknown options, --force and
    the options the script sets itself are refused.
    #>
    param(
        [string[]] $Choices,
        [string] $ConfigDir,
        [string] $DataDir,
        [string] $LogDir,
        [switch] $CopyCertificates
    )
    $configDir = $ConfigDir.TrimEnd('\')
    $result = New-Object System.Collections.Generic.List[string]
    $copies = New-Object System.Collections.Generic.List[object]
    $usedNames = @{}
    $result.AddRange([string[]] @('config', 'init', '--out', (Join-Path $configDir 'appsettings.json'),
            '--data-dir', $DataDir.TrimEnd('\'),
            '--pepper-file', (Join-Path (Join-Path $configDir 'secrets') $script:PepperName),
            '--log-file', (Join-Path $LogDir.TrimEnd('\') 'keysgateway.log')))
    $items = @($Choices | Where-Object { $_ -ne $null -and $_.Trim() -ne '' } | ForEach-Object { $_.Trim() })
    for ($i = 0; $i -lt $items.Count; $i++) {
        $option = $items[$i]
        if ($script:InitFlagOptions -contains $option) { $result.Add($option); continue }
        if ($script:InitValueOptions -notcontains $option) { throw "The installer option '$option' is not allowed." }
        if ($i + 1 -ge $items.Count) { throw "The installer option '$option' has no value." }
        $value = $items[++$i]
        if ($value.StartsWith('--')) { throw "The installer option '$option' has no value." }
        if ($CopyCertificates -and $script:InitFileOptions -contains $option) {
            $leaf = Split-Path -Leaf $value
            $name = $leaf
            $n = 1
            while ($usedNames.ContainsKey($name.ToLowerInvariant())) {
                $n++
                $name = [System.IO.Path]::GetFileNameWithoutExtension($leaf) + "-$n" + [System.IO.Path]::GetExtension($leaf)
            }
            $usedNames[$name.ToLowerInvariant()] = $true
            $destination = Join-Path (Join-Path $configDir 'certs') $name
            $copies.Add([pscustomobject]@{ Source = $value; Destination = $destination })
            $value = $destination
        }
        $result.Add($option)
        $result.Add($value)
    }
    return [pscustomobject]@{ Arguments = $result.ToArray(); Copies = $copies.ToArray() }
}

function Remove-KgJsonComments([string] $Text) {
    <# Removes // and /* */ comments and trailing commas outside strings, so that ConvertFrom-Json (5.1) reads the file. #>
    $out = New-Object System.Text.StringBuilder
    $i = 0
    $n = $Text.Length
    $inString = $false
    while ($i -lt $n) {
        $c = $Text[$i]
        if ($inString) {
            [void] $out.Append($c)
            if ($c -eq '\' -and $i + 1 -lt $n) { [void] $out.Append($Text[$i + 1]); $i += 2; continue }
            if ($c -eq '"') { $inString = $false }
            $i++
            continue
        }
        if ($c -eq '"') { $inString = $true; [void] $out.Append($c); $i++; continue }
        if ($c -eq '/' -and $i + 1 -lt $n -and $Text[$i + 1] -eq '/') {
            while ($i -lt $n -and $Text[$i] -ne "`n") { $i++ }
            continue
        }
        if ($c -eq '/' -and $i + 1 -lt $n -and $Text[$i + 1] -eq '*') {
            $end = $Text.IndexOf('*/', $i + 2)
            if ($end -lt 0) { $i = $n } else { $i = $end + 2 }
            continue
        }
        if ($c -eq ',') {
            $j = $i + 1
            while ($j -lt $n -and [char]::IsWhiteSpace($Text[$j])) { $j++ }
            if ($j -lt $n -and ($Text[$j] -eq '}' -or $Text[$j] -eq ']')) { $i++; continue }
        }
        [void] $out.Append($c)
        $i++
    }
    return $out.ToString()
}

function Get-KgProperty($Object, [string] $Name) {
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Get-KgUrlEndpoint([string] $Url) {
    # Host and port of a Kestrel URL such as https://0.0.0.0:8200 or http://[::1]:8201.
    if ($Url -notmatch '^[A-Za-z]+://(\[[^\]]+\]|[^/:]+)(:(\d+))?') { return $null }
    $hostName = $Matches[1]
    $port = if ($Matches[3]) { [int] $Matches[3] } elseif ($Url -match '^https') { 443 } else { 80 }
    return [pscustomobject]@{ Host = $hostName; Port = $port }
}

function Test-KgLoopbackHost([string] $HostName) {
    $h = $HostName.Trim('[', ']').ToLowerInvariant()
    return ($h -eq 'localhost' -or $h -eq '::1' -or $h.StartsWith('127.'))
}

function Get-KgConfigFacts([string] $Text) {
    <#
    Reads what the installer needs from a configuration: the TCP ports that listen beyond the loopback interface (for
    the firewall rule) and the names of the development key environment variables. Defaults as the server's:
    KMIP 5696 on all interfaces, Vault and Health from their URLs.
    #>
    $json = (Remove-KgJsonComments $Text) | ConvertFrom-Json
    $root = Get-KgProperty $json 'KeysGateway'
    $ports = New-Object System.Collections.Generic.List[int]
    $kmip = Get-KgProperty $root 'Kmip'
    if ($null -ne $kmip -and (Get-KgProperty $kmip 'Enabled') -ne $false) {
        $address = Get-KgProperty $kmip 'Address'
        $port = Get-KgProperty $kmip 'Port'
        if ($null -eq $port) { $port = 5696 }
        if (-not ($address -and (Test-KgLoopbackHost $address))) { $ports.Add([int] $port) }
    }
    foreach ($section in 'Vault', 'Health') {
        $s = Get-KgProperty $root $section
        if ($null -eq $s -or (Get-KgProperty $s 'Enabled') -eq $false) { continue }
        $url = Get-KgProperty $s 'Url'
        if (-not $url) { continue }
        $endpoint = Get-KgUrlEndpoint $url
        if ($endpoint -and -not (Test-KgLoopbackHost $endpoint.Host) -and -not $ports.Contains($endpoint.Port)) { $ports.Add($endpoint.Port) }
    }
    $variables = @([regex]::Matches($Text, '"DevelopmentKeyEnvironmentVariable"\s*:\s*"([A-Za-z_][A-Za-z0-9_]*)"') |
            ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
    return [pscustomobject]@{ Ports = $ports.ToArray(); DevelopmentKeyVariables = $variables }
}

function Format-KgMessageLine([string] $Id, [string[]] $Arguments) {
    $parts = @($Id) + @($Arguments | ForEach-Object { ([string] $_).Replace('|', '/').Replace("`r", ' ').Replace("`n", ' ') })
    return ($parts -join '|')
}

# --------------------------------------------------------------------------------------------- logging and messages

function Write-KgLogStream([string] $Text) {
    # Appends to the held setup.log handle (never reopened by path) and flushes, so that the lines survive a failure.
    try {
        $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Text)
        $script:LogStream.Write($bytes, 0, $bytes.Length)
        $script:LogStream.Flush()
    }
    catch { }
}

function Write-KgLog([string] $Text) {
    $line = '{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}' -f (Get-Date), $Action, $Text
    if ($script:LogStream) { Write-KgLogStream ($line + "`r`n") }
    else { $script:LogBuffer.Add($line) }
    Write-Host $line
}

function Test-KgAdminOwned([string] $Path) {
    # True when the item exists, is not a link and is owned by SYSTEM or Administrators.
    $attributes = Get-KgItemAttributes $Path
    if ($null -eq $attributes -or (Test-KgIsLink $attributes)) { return $false }
    try {
        $item = if (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0) { New-Object System.IO.DirectoryInfo($Path) } else { New-Object System.IO.FileInfo($Path) }
        return (@($script:SidSystem, $script:SidAdministrators) -contains (Get-KgOwnerSid $item))
    }
    catch { return $false }
}

function Get-KgLogHandleProblem([System.IO.FileStream] $Stream, [string] $Path) {
    <# $null when the opened setup.log may be written: the name is (still) not a link, and the file behind the handle is
       owned by SYSTEM, the Administrators or this account (the service, which may write to the log folder, owns what it
       creates there). The owner is read through the handle, so it is the file that is actually written. #>
    if (Test-KgIsLink (Get-KgItemAttributes $Path)) { return "$Path is a link" }
    try {
        $sections = [System.Security.AccessControl.AccessControlSections]::Owner
        $security = if ($Stream.PSObject.Methods['GetAccessControl']) { $Stream.GetAccessControl() }   # .NET Framework
        else { [System.IO.FileSystemAclExtensions]::GetAccessControl($Stream) }
        $owner = $security.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    }
    catch { return "the owner of $Path cannot be read" }
    $self = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if (@($script:SidSystem, $script:SidAdministrators, $self) -notcontains $owner) { return "$Path is owned by $owner" }
    return $null
}

function Open-KgLogFile {
    <# Starts writing setup.log (elevated), but only into a log folder that is not a link and is owned by SYSTEM or
       Administrators, and only into a setup.log that is the same; the lines logged before are written first.
       The file is opened once and the handle is held until the end: it is never reopened by path, and while it
       is open nobody can write to, rename, delete or replace it (sharing: read only). A missing file is created with
       CreateNew, which does not follow a link planted under the name; after opening, the name and the owner of the
       opened file are checked again. #>
    if ($script:LogStream -or -not $LogDir) { return }
    if (-not (Test-KgAdminOwned $LogDir)) { return }
    $file = Join-Path $LogDir 'setup.log'
    $attributes = Get-KgItemAttributes $file
    if ($null -ne $attributes -and -not (Test-KgAdminOwned $file)) { Write-Host "setup.log is not written: $file is not owned by an administrator."; return }
    $mode = if ($null -eq $attributes) { [System.IO.FileMode]::CreateNew } else { [System.IO.FileMode]::Open }
    try { $stream = New-Object System.IO.FileStream($file, $mode, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read) }
    catch { Write-Host "setup.log is not written: $($_.Exception.Message)"; return }
    $problem = Get-KgLogHandleProblem $stream $file
    if ($problem) { $stream.Dispose(); Write-Host "setup.log is not written: $problem."; return }
    [void] $stream.Seek(0, [System.IO.SeekOrigin]::End)
    $script:LogStream = $stream
    $script:LogFile = $file
    Write-KgLogStream ((($script:LogBuffer.ToArray() + '') -join "`r`n"))
    $script:LogBuffer.Clear()
}

function Close-KgLogFile {
    # Releases the setup.log handle; later lines are only shown (Purge deletes the log folder).
    if ($script:LogStream) {
        try { $script:LogStream.Dispose() } catch { }
    }
    $script:LogStream = $null
    $script:LogFile = $null
}

function Add-KgMessage([string] $Id, [string[]] $Arguments = @()) {
    $script:Messages.Add((Format-KgMessageLine $Id $Arguments))
    Write-KgLog ("message {0}: {1}" -f $Id, ($Arguments -join ' | '))
}

function Save-KgMessages {
    <# Creates the message file exclusively: the installer names it in a temporary folder that other users can write to
       (C:\Windows\Temp when it runs as SYSTEM), and a file planted there must not be written to or read from. #>
    if (-not $MessageFile) { return }
    try {
        $stream = New-Object System.IO.FileStream($MessageFile, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $writer = New-Object System.IO.StreamWriter($stream, (New-Object System.Text.UTF8Encoding($true)))
            foreach ($line in $script:Messages) { $writer.WriteLine($line) }
            $writer.Flush()
        }
        finally { $stream.Dispose() }
    }
    catch { Write-KgLog "Could not write the message file: $($_.Exception.Message)" }
}

# --------------------------------------------------------------------------------------------- system helpers

function Invoke-KgProcess {
    <# Runs a program with a properly quoted command line; returns ExitCode and Output. With -ChildEnvironment the
       variables in $script:ChildEnvironment are added for the child only (the development key, which must appear
       neither on a command line nor in a function parameter that module logging could record). #>
    param([string] $File, [string[]] $Arguments, [switch] $ChildEnvironment, [switch] $Quiet)
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $File
    $info.Arguments = ConvertTo-KgCommandLine $Arguments
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    # An explicit working folder. Otherwise the child inherits this process's current folder, which CreateProcess can
    # reject (ERROR_DIRECTORY, "The directory name is invalid"): under Inno Setup that made every child fail. The system
    # folder always exists and only administrators can write to it; every path the helper passes is absolute.
    $info.WorkingDirectory = [Environment]::SystemDirectory
    if ($ChildEnvironment) { foreach ($key in $script:ChildEnvironment.Keys) { $info.EnvironmentVariables[$key] = $script:ChildEnvironment[$key] } }
    if (-not $Quiet) { Write-KgLog ("run: {0} {1}" -f $File, $info.Arguments) }
    try { $process = [System.Diagnostics.Process]::Start($info) }
    catch {
        # The file name and the working folder only: never the arguments.
        $reason = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }
        Write-KgLog ("could not start {0} (working folder {1}): {2}" -f $File, $info.WorkingDirectory, $reason)
        throw "Could not start '$File' (working folder '$($info.WorkingDirectory)'): $reason"
    }
    $errorTask = $process.StandardError.ReadToEndAsync()
    $output = $process.StandardOutput.ReadToEnd()
    $process.WaitForExit()
    $text = ($output + $errorTask.Result).Trim()
    if (-not $Quiet -and $text) { foreach ($line in ($text -split "`r?`n")) { Write-KgLog "  | $line" } }
    return [pscustomobject]@{ ExitCode = $process.ExitCode; Output = $text }
}

function Invoke-KgSc([string[]] $Arguments, [switch] $AllowFailure) {
    $sc = Join-Path $env:SystemRoot 'System32\sc.exe'
    $r = Invoke-KgProcess -File $sc -Arguments $Arguments
    if ($r.ExitCode -ne 0 -and -not $AllowFailure) { throw "sc.exe $($Arguments[0]) failed with exit code $($r.ExitCode): $($r.Output)" }
    return $r
}

function Get-KgService {
    return Get-CimInstance -ClassName Win32_Service -Filter "Name='$($script:ServiceName)'" -ErrorAction SilentlyContinue
}

function Wait-KgServiceState([string] $State, [int] $Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        $s = Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue
        if ($null -eq $s) { return $false }
        if ($s.Status.ToString() -eq $State) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Get-KgServiceSid {
    return Get-KgServiceSidFor $script:ServiceName
}

function Set-KgDirectoryAcl {
    <# Replaces the ACL of a folder: inheritance removed, exactly the given rules (inherited by files and subfolders),
       owner set when given. Existing children that inherit get the new rules. A folder owned by an account outside
       TrustedOwners (default: SYSTEM, Administrators, TrustedInstaller, the service and this user) is refused before
       anything is changed, and the folder is read back afterwards. #>
    param([string] $Path, [object[]] $Rules, [string] $OwnerSid, [string[]] $TrustedOwners)
    $self = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if (-not $TrustedOwners) {
        $TrustedOwners = @($script:SidSystem, $script:SidAdministrators, $script:SidTrustedInstaller, (Get-KgServiceSid), $self)
    }
    # Links are refused: the new ACL would be applied to (or propagated into) the folder the link points to. The item's
    # own attributes are read, so a dangling junction is refused too.
    $attributes = Get-KgItemAttributes $Path
    if (Test-KgIsLink $attributes) { throw "'$Path' is a link (reparse point); its permissions are not changed." }
    if ($null -ne $attributes -and ($attributes -band [System.IO.FileAttributes]::Directory) -eq 0) { throw "'$Path' is a file, not a folder." }
    if ($null -ne $attributes) {
        # The owner of a folder may always change its ACL, and keeps a handle it opened for that across our change. A
        # folder that another account created (for example after the planted-folder check) is refused, not taken over:
        # setting the owner to Administrators would hide it from every later check.
        $existingOwner = Get-KgOwnerSid (New-Object System.IO.DirectoryInfo($Path))
        if ($TrustedOwners -notcontains $existingOwner) {
            throw "'$Path' is owned by another account ($existingOwner); its permissions are not changed."
        }
    }
    $found = @(Get-KgUntrustedItems $Path $null)
    if ($found.Count -gt 0) {
        if ($found[0].Reason -eq 'link') { throw "'$($found[0].Path)' is a link (reparse point); the permissions of '$Path' are not changed." }
        throw "'$($found[0].Path)' cannot be listed; the permissions of '$Path' are not changed."
    }
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetAccessRuleProtection($true, $false)
    if ($OwnerSid) { $security.SetOwner((New-Object System.Security.Principal.SecurityIdentifier($OwnerSid))) }
    foreach ($rule in $Rules) {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($rule.Sid)
        $ace = New-Object System.Security.AccessControl.FileSystemAccessRule($sid,
            [System.Security.AccessControl.FileSystemRights] $rule.Rights,
            ([System.Security.AccessControl.InheritanceFlags] 'ContainerInherit, ObjectInherit'),
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $security.AddAccessRule($ace)
    }
    $info = New-Object System.IO.DirectoryInfo($Path)
    if ($null -eq $attributes) {
        # A new folder gets its ACL when it is created, so it never has an inherited one. Missing parents are created
        # the same way: SYSTEM and Administrators full control, Users read.
        $parent = $info.Parent
        if ($parent -and $null -eq (Get-KgItemAttributes $parent.FullName)) {
            Set-KgDirectoryAcl -Path $parent.FullName -Rules (Get-KgAncestorSpec) -OwnerSid $OwnerSid
        }
        if ([System.IO.Directory].GetMethod('CreateDirectory', [type[]] @([string], [System.Security.AccessControl.DirectorySecurity]))) {
            [void] [System.IO.Directory]::CreateDirectory($Path, $security)   # .NET Framework (Windows PowerShell 5.1)
        }
        else { [System.IO.FileSystemAclExtensions]::Create($info, $security) }
        $info.Refresh()
        # Creating a folder that exists succeeds silently. If another account created it after the planted-folder check,
        # it owns the folder and may hold a handle that can change the ACL again after ours is set: refuse it before
        # changing anything. A folder this process created is owned by SYSTEM, the Administrators or this user.
        $creator = Get-KgOwnerSid $info
        if (@($script:SidSystem, $script:SidAdministrators, $self) -notcontains $creator) {
            throw "'$Path' was created by another account ($creator) while setup was running; its permissions are not changed."
        }
    }
    # Not Set-Acl: it may try to write the audit rules too, which needs SeSecurityPrivilege.
    if ($info.PSObject.Methods['SetAccessControl']) { $info.SetAccessControl($security) }
    else { [System.IO.FileSystemAclExtensions]::SetAccessControl($info, $security) }
    # Read back what is at the path now: still a folder and not a link, with the owner and exactly the rules just set.
    # A folder that was swapped in between the checks above and the change is refused.
    $after = Get-KgItemAttributes $Path
    if ($null -eq $after -or (Test-KgIsLink $after) -or ($after -band [System.IO.FileAttributes]::Directory) -eq 0) {
        throw "'$Path' was replaced while setup was changing its permissions."
    }
    $info = New-Object System.IO.DirectoryInfo($Path)
    $owner = Get-KgOwnerSid $info
    $ownerOk = if ($OwnerSid) { $owner -eq $OwnerSid } else { $TrustedOwners -contains $owner }
    if (-not $ownerOk) { throw "'$Path' is owned by $owner after its permissions were set; it was replaced or changed while setup was running." }
    $problems = @(Test-KgDirectoryAcl -Path $Path -Rules $Rules)
    if ($problems.Count -gt 0) { throw "The permissions of '$Path' do not match after they were set ($($problems -join '; '))." }
}

function Test-KgDirectoryAcl {
    <# Returns the differences between a folder's ACL and the rules (empty when they match exactly). #>
    param([string] $Path, [object[]] $Rules)
    $problems = New-Object System.Collections.Generic.List[string]
    $acl = Get-Acl -LiteralPath $Path
    if (-not $acl.AreAccessRulesProtected) { $problems.Add('inheritance is not removed') }
    $actual = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    foreach ($rule in $Rules) {
        $wanted = [System.Security.AccessControl.FileSystemRights] $rule.Rights
        $match = @($actual | Where-Object { $_.IdentityReference.Value -eq $rule.Sid -and $_.AccessControlType -eq 'Allow' -and
                (($_.FileSystemRights -band $wanted) -eq $wanted) })
        if ($match.Count -eq 0) { $problems.Add("$($rule.Sid) lacks $($rule.Rights)") }
    }
    foreach ($ace in $actual) {
        $sid = $ace.IdentityReference.Value
        $rule = @($Rules | Where-Object { $_.Sid -eq $sid })
        if ($rule.Count -eq 0) { $problems.Add("unexpected entry for $sid ($($ace.FileSystemRights))"); continue }
        $allowed = [System.Security.AccessControl.FileSystemRights] $rule[0].Rights
        $extra = $ace.FileSystemRights -band (-bnot ($allowed -bor [System.Security.AccessControl.FileSystemRights]::Synchronize))
        if ($extra -ne 0) { $problems.Add("$sid has more than $($rule[0].Rights): $($ace.FileSystemRights)") }
    }
    return $problems.ToArray()
}

function Copy-KgNewFile([string] $Source, [string] $Destination) {
    <# Copies the bytes into a new file that inherits the ACL of its folder (fails if the destination exists). Nothing
       of the content is logged. #>
    $bytes = [System.IO.File]::ReadAllBytes($Source)
    $stream = New-Object System.IO.FileStream($Destination, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length) }
    finally { $stream.Dispose(); [Array]::Clear($bytes, 0, $bytes.Length) }
}

$script:ChildEnvironment = @{}

# --------------------------------------------------------------------------------------------- licence key

$script:LicenseKeyName = 'license.key'
$script:LicenseKeyOldName = 'license.key.old'

function Test-KgLicenseKeyTarget([string] $Path) {
    <# $true when Path may be replaced or renamed: it does not exist, or it is a file and not a link. A link (junction,
       symbolic link) or a folder at the name is refused with the message LinkRefused: renaming or deleting it could
       touch what it points to, and a key copied through it would land elsewhere. #>
    $attributes = Get-KgItemAttributes $Path
    if ($null -eq $attributes) { return $true }
    if ((Test-KgIsLink $attributes) -or ($attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
        Write-KgLog "Refused: '$Path' is a link or a folder, not a licence key file."
        Add-KgMessage 'LinkRefused' @($Path)
        return $false
    }
    return $true
}

function Move-KgLicenseKeyFile([string] $ConfigDir) {
    <# Renames <ConfigDir>\license.key to license.key.old. An older license.key.old is first renamed to a temporary name
       and deleted only once the move has succeeded; when the move fails, it gets its name back and the exception goes
       on to the caller. Both names have been checked by the caller. #>
    $key = Join-Path $ConfigDir $script:LicenseKeyName
    $old = Join-Path $ConfigDir $script:LicenseKeyOldName
    $parked = $null
    $attributes = Get-KgItemAttributes $old
    if ($null -ne $attributes) {
        if (($attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0) { [System.IO.File]::SetAttributes($old, ($attributes -band (-bnot [System.IO.FileAttributes]::ReadOnly))) }
        $parked = Join-Path $ConfigDir ($script:LicenseKeyOldName + '.' + [guid]::NewGuid().ToString('N') + '.tmp')
        [System.IO.File]::Move($old, $parked)
    }
    try { [System.IO.File]::Move($key, $old) }
    catch {
        if ($parked) { [System.IO.File]::Move($parked, $old) }
        throw
    }
    if ($parked) {
        try {
            [System.IO.File]::Delete($parked)
            Write-KgLog "The older $old was replaced."
        }
        catch { Write-KgLog "The older $old was replaced, but its renamed copy $parked could not be deleted ($($_.Exception.GetBaseException().GetType().FullName)); delete it by hand." }
    }
    Write-KgLog "The installed licence key $key was renamed to $old."
    return $old
}

function Install-KgLicenseKey {
    <#
    Stores a licence key file as <ConfigDir>\license.key. A different installed key is renamed to license.key.old (an
    older license.key.old is replaced); the same key is kept as it is. The new file is created in the folder, so it
    inherits the folder's protected ACL (no explicit entries). Links at either name are refused. Returns $true when
    license.key holds the key afterwards. Nothing of the key text is logged.
    #>
    param([string] $Source, [string] $ConfigDir)
    if (-not $Source -or -not (Test-Path -LiteralPath $Source -PathType Leaf)) {
        Write-KgLog "The licence key file '$Source' does not exist."
        Add-KgMessage 'FileNotFound' @($Source)
        return $false
    }
    $key = Join-Path $ConfigDir $script:LicenseKeyName
    $old = Join-Path $ConfigDir $script:LicenseKeyOldName
    if (-not (Test-KgLicenseKeyTarget $key)) { return $false }
    if ($null -ne (Get-KgItemAttributes $key)) {
        $new = [System.IO.File]::ReadAllBytes($Source)
        $installed = [System.IO.File]::ReadAllBytes($key)
        $same = $new.Length -eq $installed.Length
        if ($same) { for ($i = 0; $i -lt $new.Length; $i++) { if ($new[$i] -ne $installed[$i]) { $same = $false; break } } }
        [Array]::Clear($new, 0, $new.Length); [Array]::Clear($installed, 0, $installed.Length)
        if ($same) {
            Write-KgLog "The installed licence key $key is the given key; it is kept."
            Add-KgMessage 'LicenseKeyStored' @($key)
            return $true
        }
        if (-not (Test-KgLicenseKeyTarget $old)) { return $false }
        [void] (Move-KgLicenseKeyFile $ConfigDir)
    }
    Copy-KgNewFile $Source $key
    Write-KgLog "The licence key was stored in $key ($((Get-Item -LiteralPath $key).Length) bytes)."
    Add-KgMessage 'LicenseKeyStored' @($key)
    return $true
}

function Move-KgLicenseKeyAside {
    <# Renames an installed <ConfigDir>\license.key to license.key.old (an older one is replaced), when a licence without
       a key was chosen. Returns $true when a key was renamed, $false when there was none or a link was refused. #>
    param([string] $ConfigDir)
    $key = Join-Path $ConfigDir $script:LicenseKeyName
    $old = Join-Path $ConfigDir $script:LicenseKeyOldName
    if ($null -eq (Get-KgItemAttributes $key)) { Write-KgLog "No licence key is installed ($key)."; return $false }
    if (-not (Test-KgLicenseKeyTarget $key)) { return $false }
    if (-not (Test-KgLicenseKeyTarget $old)) { return $false }
    [void] (Move-KgLicenseKeyFile $ConfigDir)
    Add-KgMessage 'LicenseKeyRetired' @($old)
    return $true
}

function Assert-KgLicenseKeyParameters {
    if ($LicenseKeyFile -and $RetireLicenseKey) { throw '-LicenseKeyFile and -RetireLicenseKey cannot be given together.' }
}

function Invoke-KgLicenseKeyStep {
    <# The licence key part of Configure: -LicenseKeyFile stores the key, -RetireLicenseKey renames an installed one.
       Returns $false when the key could not be stored or a link was refused. #>
    Assert-KgLicenseKeyParameters
    if ($LicenseKeyFile) { return (Install-KgLicenseKey -Source $LicenseKeyFile -ConfigDir $ConfigDir) }
    if ($RetireLicenseKey) {
        $key = Join-Path $ConfigDir $script:LicenseKeyName
        if ($null -eq (Get-KgItemAttributes $key)) { Write-KgLog "No licence key is installed ($key); nothing to rename."; return $true }
        return (Move-KgLicenseKeyAside -ConfigDir $ConfigDir)
    }
    return $true
}

function Invoke-KgLicenseKeyStepSafely {
    <# Invoke-KgLicenseKeyStep for Configure: an exception (a locked or unreadable key file) is logged by its type only
       and reported (LicenseKeyFailed), and $false is returned, so that the pepper, the configuration and its
       validation still run; Configure then exits with 2. #>
    try { return (Invoke-KgLicenseKeyStep) }
    catch {
        # The innermost type: a .NET method call arrives wrapped in a MethodInvocationException.
        Write-KgLog "The licence key step failed ($($_.Exception.GetBaseException().GetType().FullName)); the rest of the configuration goes on."
        Add-KgMessage 'LicenseKeyFailed' @($script:LogFile)
        return $false
    }
}

# --------------------------------------------------------------------------------------------- actions

function Invoke-KgStop {
    $service = Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue
    if ($null -eq $service) { Add-KgMessage 'ServiceNotInstalled'; return 0 }
    if ($service.Status.ToString() -eq 'Stopped') { Add-KgMessage 'ServiceNotRunning'; return 0 }
    Write-KgLog "Stopping the service (state $($service.Status))."
    $processId = 0
    $cim = Get-KgService
    if ($cim) { $processId = [int] $cim.ProcessId }
    try { Stop-Service -Name $script:ServiceName -Force -ErrorAction Stop } catch { Write-KgLog "Stop-Service: $($_.Exception.Message)" }
    if (Wait-KgServiceState 'Stopped' 90) {
        # The files of the service can be replaced only when its process has exited.
        if ($processId -gt 0) {
            $process = Get-Process -Id $processId -ErrorAction SilentlyContinue
            if ($process -and -not $process.WaitForExit(30000)) {
                Write-KgLog "The service process $processId is still running 30 seconds after the stop."
                Add-KgMessage 'ServiceStopFailed' @($script:LogFile)
                return 2
            }
        }
        Add-KgMessage 'ServiceStopped'
        return 0
    }
    Add-KgMessage 'ServiceStopFailed' @($script:LogFile)
    return 2
}

function Invoke-KgPrepare {
    foreach ($name in 'InstallDir', 'ConfigDir', 'DataDir', 'LogDir') {
        if (-not (Get-Variable -Name $name -ValueOnly)) { throw "-$name is required." }
    }
    # Read-only, before anything else: a fresh installation never takes over a folder that holds other files.
    if ($Fresh -and -not (Test-KgInstallDirUsable $InstallDir)) {
        Write-KgLog "Refused: the installation folder '$InstallDir' is not empty and holds no $($script:ServerExe)."
        Add-KgMessage 'InstallDirNotEmpty' @($InstallDir)
        return 2
    }
    if (-not (Test-KgFolders)) { return 2 }
    $missing = @(Get-KgFolderTargets | Where-Object { $null -eq (Get-KgItemAttributes $_.Path) } | ForEach-Object { $_.Path })
    if ($Fresh -and -not (Test-KgPlantedFolders)) { return 2 }
    Set-KgPermissions
    # Again after locking: something planted between the check and the lock is found now, and the result holds,
    # because only administrators can write into the folders any more. On an upgrade: the folders created just now.
    if ($Fresh) { if (-not (Test-KgPlantedFolders)) { return 2 } }
    elseif ($missing.Count -gt 0) { if (-not (Test-KgPlantedFolders $missing)) { return 2 } }
    Open-KgLogFile
    return (Invoke-KgStop)
}

function Set-KgService {
    $binary = Get-KgServiceBinaryPath $InstallDir $ConfigDir
    $existing = Get-KgService
    if ($null -eq $existing) {
        New-Service -Name $script:ServiceName -BinaryPathName $binary -DisplayName 'KeysGateway' -StartupType Automatic | Out-Null
        # Delayed automatic start only when the service is created; an upgrade keeps the administrator's start type.
        [void] (Invoke-KgSc @('config', $script:ServiceName, 'start=', 'delayed-auto'))
        Add-KgMessage 'ServiceCreated'
    }
    else {
        if ($existing.PathName -ne $binary) { [void] (Invoke-KgSc @('config', $script:ServiceName, 'binPath=', $binary)) }
        Write-KgLog "The service exists (start mode $($existing.StartMode), state $($existing.State)); its start type is kept."
        Add-KgMessage 'ServiceUpdated'
    }
    # Service SID type unrestricted: the virtual account NT SERVICE\KeysGateway needs the service SID, and the folder
    # ACLs grant access to that SID. "restricted" (a write-restricted token) is not used: every object the service
    # writes would then need an entry for the service SID, which the TLS private keys of the certificate store, the
    # Event Log and the runtime's temporary files do not have.
    [void] (Invoke-KgSc @('sidtype', $script:ServiceName, 'unrestricted'))
    # Only the privileges the service needs; this takes effect at the next start of the service.
    [void] (Invoke-KgSc @('privs', $script:ServiceName, ($script:ServicePrivileges -join '/')))
    [void] (Invoke-KgSc @('config', $script:ServiceName, 'obj=', $script:ServiceAccount))
    [void] (Invoke-KgSc @('failure', $script:ServiceName, 'reset=', '86400', 'actions=', 'restart/60000/restart/60000/restart/300000'))
    [void] (Invoke-KgSc @('failureflag', $script:ServiceName, '1'))
}

function Get-KgFolderTargets {
    $root = Split-Path -Parent $ConfigDir.TrimEnd('\')
    return @(
        @{ Path = $InstallDir; Kind = 'app' },
        @{ Path = $root; Kind = 'root' },
        @{ Path = $ConfigDir; Kind = 'config' },
        @{ Path = $LogDir; Kind = 'logs' },
        @{ Path = $DataDir; Kind = 'data' })
}

function Test-KgFolders {
    # Returns $false (with a message) when a folder is not acceptable.
    foreach ($t in (Get-KgFolderTargets)) {
        $allowed = if ($t.Kind -eq 'app') { @($InstallDir) } else { @() }
        $problem = Test-KgSafeDirectory $t.Path $allowed
        if (-not $problem -and $t.Kind -ne 'app' -and ((Test-KgPathInside $t.Path $InstallDir) -or (Test-KgPathInside $InstallDir $t.Path))) {
            $problem = 'it overlaps the installation folder'
        }
        if ($problem) {
            Write-KgLog "The folder '$($t.Path)' cannot be used: $problem."
            Add-KgMessage 'UnsafeFolder' @($t.Path)
            return $false
        }
    }
    # A custom installation or data folder: a user who may rename one of its parents could replace it. The fixed
    # ProgramData\KeysGateway folders (and a data folder inside them) are covered by the planted-folder checks.
    $root = Split-Path -Parent $ConfigDir.TrimEnd('\')
    $trusted = @($script:SidSystem, $script:SidAdministrators, $script:SidTrustedInstaller)
    foreach ($t in (Get-KgFolderTargets)) {
        if ($t.Kind -ne 'app' -and $t.Kind -ne 'data') { continue }
        if ($t.Kind -eq 'data' -and (Test-KgPathInside $t.Path $root)) { continue }
        $problems = @(Get-KgAncestorProblems -Path $t.Path -TrustedSids $trusted)
        if ($problems.Count -gt 0) {
            foreach ($p in $problems) { Write-KgLog "Refused: parent '$($p.Path)' of '$($t.Path)' ($($p.Reason))." }
            Add-KgMessage 'UnsafeParent' @($t.Path, $problems[0].Path)
            return $false
        }
    }
    return $true
}

function Test-KgPlantedFolders([string[]] $Paths) {
    # Folders that exist must not hold links or items that a non-administrator created (any local user can create
    # folders below ProgramData or a drive root). Without Paths: every folder of the installation.
    $trusted = @($script:SidSystem, $script:SidAdministrators, $script:SidTrustedInstaller, (Get-KgServiceSid))
    if (-not $Paths) { $Paths = @(Get-KgFolderTargets | ForEach-Object { $_.Path }) }
    foreach ($path in $Paths) {
        $items = @(Get-KgUntrustedItems $path $trusted)
        if ($items.Count -gt 0) {
            foreach ($i in $items) { Write-KgLog "Refused: '$($i.Path)' ($($i.Reason))." }
            if ($items[0].Reason -eq 'link') { Add-KgMessage 'LinkRefused' @($items[0].Path) }
            else { Add-KgMessage 'UntrustedItem' @($items[0].Path) }
            return $false
        }
    }
    if (-not (Test-KgDataDirectoryUsable $DataDir)) {
        Add-KgMessage 'DataDirNotEmpty' @($DataDir)
        return $false
    }
    return $true
}

function Set-KgPermissions {
    $serviceSid = Get-KgServiceSid
    if (-not (Test-KgFolders)) { throw 'A folder of the installation cannot be used (see the messages above).' }
    foreach ($t in (Get-KgFolderTargets)) {
        Set-KgDirectoryAcl -Path $t.Path -Rules (Get-KgAclSpec $t.Kind $serviceSid) -OwnerSid $script:SidAdministrators
        Write-KgLog "Permissions set on $($t.Path) ($($t.Kind))."
    }
    foreach ($sub in 'secrets', 'certs') {
        $path = Join-Path $ConfigDir $sub
        if (-not (Test-Path -LiteralPath $path)) { New-Item -ItemType Directory -Path $path | Out-Null }
    }
}

function Register-KgEventSource {
    if (-not [System.Diagnostics.EventLog]::SourceExists($script:EventSource)) {
        [System.Diagnostics.EventLog]::CreateEventSource($script:EventSource, 'Application')
        Write-KgLog "Event Log source '$($script:EventSource)' registered in the Application log."
    }
}

function Set-KgPepper {
    $target = Join-Path (Join-Path $ConfigDir 'secrets') $script:PepperName
    if (Test-Path -LiteralPath $target) {
        if ($PepperFile) { Write-KgLog "A pepper file is already installed; the given pepper file is not used." }
        Add-KgMessage 'PepperKept' @($target)
        return $true
    }
    if ($PepperFile) {
        if (-not (Test-Path -LiteralPath $PepperFile -PathType Leaf)) { Add-KgMessage 'FileNotFound' @($PepperFile); return $false }
        Copy-KgNewFile $PepperFile $target
        Add-KgMessage 'PepperCopied' @($target)
        return $true
    }
    $r = Invoke-KgProcess -File (Join-Path $InstallDir $script:ServerExe) -Arguments @('pepper', 'create', '--out', $target)
    if ($r.ExitCode -ne 0) { Add-KgMessage 'PepperFailed' @($script:LogFile); return $false }
    Add-KgMessage 'PepperCreated' @($target)
    return $true
}

function Set-KgConfiguration {
    # Returns $true when appsettings.json exists afterwards.
    $example = Join-Path $InstallDir 'appsettings.example.json'
    if (Test-Path -LiteralPath $example) {
        [System.IO.File]::WriteAllBytes((Join-Path $ConfigDir 'appsettings.example.json'), [System.IO.File]::ReadAllBytes($example))
    }
    $target = Join-Path $ConfigDir 'appsettings.json'
    if (Test-Path -LiteralPath $target) {
        if ($ConfigFile -or $InitArgsFile) { Write-KgLog 'A configuration is already installed; it is not replaced.' }
        Add-KgMessage 'ConfigKept' @($target)
        return $true
    }
    if ($ConfigFile) {
        if (-not (Test-Path -LiteralPath $ConfigFile -PathType Leaf)) { Add-KgMessage 'FileNotFound' @($ConfigFile); return $false }
        Copy-KgNewFile $ConfigFile $target
        Add-KgMessage 'ConfigCopied' @($target)
        return $true
    }
    if ($InitArgsFile) {
        $choices = @(Get-Content -LiteralPath $InitArgsFile -Encoding UTF8)
        if ($GenerateCertificates) {
            $certsDir = Join-Path $ConfigDir 'certs'
            $hostArguments = New-Object System.Collections.Generic.List[string]
            foreach ($name in @($CertificateHosts -split '[,;\s]+' | Where-Object { $_ })) {
                if ($name -notmatch '^[A-Za-z0-9._:-]{1,253}$') { Add-KgMessage 'CertificateHostInvalid' @($name); return $false }
                $hostArguments.Add('--host'); $hostArguments.Add($name)
            }
            $r = Invoke-KgProcess -File (Join-Path $InstallDir $script:ServerExe) -Arguments (@('cert', 'create', '--out-dir', $certsDir) + $hostArguments.ToArray())
            if ($r.ExitCode -ne 0) { Add-KgMessage 'CertificatesFailed' @($script:LogFile); return $false }
            Add-KgMessage 'CertificatesGenerated' @($certsDir)
            $choices += @('--server-cert', (Join-Path $certsDir 'server.pem'), '--server-key', (Join-Path $certsDir 'server.key'))
            # The authority is the CA of the client certificates, which only KMIP uses.
            if ($choices -notcontains '--no-kmip') { $choices += @('--client-ca', (Join-Path $certsDir 'ca.pem')) }
        }
        $plan = Get-KgInitArguments -Choices $choices -ConfigDir $ConfigDir -DataDir $DataDir -LogDir $LogDir -CopyCertificates:$CopyCertificates
        foreach ($copy in $plan.Copies) {
            if (-not (Test-Path -LiteralPath $copy.Source -PathType Leaf)) { Add-KgMessage 'FileNotFound' @($copy.Source); return $false }
            $destination = $copy.Destination
            $n = 1
            while (Test-Path -LiteralPath $destination) {
                $same = (Get-FileHash -LiteralPath $destination).Hash -eq (Get-FileHash -LiteralPath $copy.Source).Hash
                if ($same) { break }
                $n++
                $destination = Join-Path (Split-Path -Parent $copy.Destination) ([System.IO.Path]::GetFileNameWithoutExtension($copy.Destination) + "-$n" + [System.IO.Path]::GetExtension($copy.Destination))
            }
            if (-not (Test-Path -LiteralPath $destination)) { Copy-KgNewFile $copy.Source $destination }
            if ($destination -ne $copy.Destination) {
                $index = [Array]::IndexOf($plan.Arguments, $copy.Destination)
                if ($index -ge 0) { $plan.Arguments[$index] = $destination }
            }
            Add-KgMessage 'CertificateCopied' @($destination)
        }
        $r = Invoke-KgProcess -File (Join-Path $InstallDir $script:ServerExe) -Arguments $plan.Arguments
        if ($r.ExitCode -ne 0) { Add-KgMessage 'ConfigInitFailed' @($script:LogFile); return $false }
        Add-KgMessage 'ConfigCreated' @($target)
        return $true
    }
    Add-KgMessage 'ConfigMissing' @($target)
    return $false
}

function Set-KgDevelopmentKeys([string[]] $Variables) {
    # Evaluation configurations only: the development protector reads its key from an environment variable, which the
    # service gets from its registry Environment value. The value is generated here and never written anywhere else.
    # Registry access through .NET only, inside this function: no cmdlet and no function parameter ever carries an
    # Environment entry (PowerShell module logging records parameter bindings).
    if ($Variables.Count -eq 0) { return }
    $environment = New-Object System.Collections.Generic.List[string]
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Services\$($script:ServiceName)", $true)
    if ($null -eq $key) { throw 'The service registry key does not exist.' }
    try {
        $current = $key.GetValue('Environment', $null)
        if ($null -ne $current) { foreach ($entry in [string[]] $current) { if ($entry) { $environment.Add($entry) } } }
        $changed = $false
        foreach ($name in $Variables) {
            $present = $false
            foreach ($entry in $environment) { if ($entry.StartsWith("$name=", [StringComparison]::OrdinalIgnoreCase)) { $present = $true } }
            if ($present) {
                Write-KgLog "The development key variable $name is already set for the service; it is kept."
                continue
            }
            $bytes = New-Object byte[] 32
            $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
            try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
            $environment.Add("$name=" + [Convert]::ToBase64String($bytes))
            [Array]::Clear($bytes, 0, $bytes.Length)
            $changed = $true
            Add-KgMessage 'DevelopmentKeyCreated' @($name)
        }
        if ($changed) { $key.SetValue('Environment', $environment.ToArray(), [Microsoft.Win32.RegistryValueKind]::MultiString) }
    }
    finally { $key.Dispose() }
}

function Set-KgChildEnvironment([string[]] $Variables) {
    # Fills $script:ChildEnvironment with the named variables from the service's Environment value (.NET only).
    $script:ChildEnvironment = @{}
    if ($Variables.Count -eq 0) { return }
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Services\$($script:ServiceName)", $false)
    if ($null -eq $key) { return }
    try {
        $current = $key.GetValue('Environment', $null)
        if ($null -eq $current) { return }
        foreach ($entry in [string[]] $current) {
            $index = $entry.IndexOf('=')
            if ($index -le 0) { continue }
            $name = $entry.Substring(0, $index)
            if ($Variables -contains $name) { $script:ChildEnvironment[$name] = $entry.Substring($index + 1) }
        }
    }
    finally { $key.Dispose() }
}

function Get-KgServiceDevelopmentKeyNames([string[]] $Variables) {
    # The names (never the values) of the development key variables in the service's Environment value (.NET only).
    $names = New-Object System.Collections.Generic.List[string]
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Services\$($script:ServiceName)", $false)
    if ($null -eq $key) { return , $names.ToArray() }
    try {
        $current = $key.GetValue('Environment', $null)
        if ($null -ne $current) {
            foreach ($entry in [string[]] $current) {
                $index = $entry.IndexOf('=')
                if ($index -le 0) { continue }
                $name = $entry.Substring(0, $index)
                if ($Variables -contains $name -and -not $names.Contains($name)) { $names.Add($name) }
            }
        }
    }
    finally { $key.Dispose() }
    return , $names.ToArray()
}

function Get-KgFirewallProfiles([bool] $IncludePublic) {
    <# The network profiles of the firewall rule: Domain and Private; Public only when asked for (-FirewallPublic). #>
    if ($IncludePublic) { return 'Domain, Private, Public' }
    return 'Domain, Private'
}

function Test-KgOnlyPublicNetworks([string[]] $Categories) {
    <# True when the computer has connected networks and every one is in the Public profile (typical of cloud VMs), so
       a rule for Domain and Private does not apply anywhere. #>
    $list = @($Categories | Where-Object { $_ })
    if ($list.Count -eq 0) { return $false }
    return (@($list | Where-Object { $_ -ne 'Public' }).Count -eq 0)
}

function Get-KgNetworkCategories {
    <# The network categories (Public, Private, DomainAuthenticated) of the connected networks; empty when unknown. #>
    try { return @(Get-NetConnectionProfile -ErrorAction Stop | ForEach-Object { [string] $_.NetworkCategory }) }
    catch { Write-KgLog "The network profiles could not be read: $($_.Exception.GetType().Name)."; return @() }
}

function Set-KgFirewall([int[]] $Ports) {
    $exe = Join-Path $InstallDir $script:ServerExe
    $profiles = Get-KgFirewallProfiles ([bool] $FirewallPublic)
    Get-NetFirewallRule -Name $script:FirewallRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Get-NetFirewallRule -Group $script:FirewallRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if ($Ports.Count -eq 0) { Write-KgLog 'No endpoint listens beyond the loopback interface; no firewall rule.'; return }
    New-NetFirewallRule -Name $script:FirewallRule -DisplayName $script:FirewallRule -Group $script:FirewallRule -Direction Inbound `
        -Action Allow -Protocol TCP -LocalPort ([string[]] $Ports) -Program $exe -Profile $profiles | Out-Null
    Write-KgLog "Firewall rule $($script:FirewallRule): TCP $($Ports -join ', ') for $exe, profiles $profiles."
    Add-KgMessage 'FirewallSet' @(($Ports -join ', '))
    if (-not $FirewallPublic) {
        $categories = @(Get-KgNetworkCategories)
        Write-KgLog "Connected network profiles: $(if ($categories.Count -gt 0) { $categories -join ', ' } else { 'none or unknown' })."
        if (Test-KgOnlyPublicNetworks $categories) {
            Write-KgLog 'Every connected network is in the Public profile, so the firewall rule (Domain and Private) does not apply to any of them. Run setup again with /FIREWALLPUBLIC, or make the network Private, to allow remote clients.'
            Add-KgMessage 'FirewallPublicNetwork'
        }
    }
}

function Invoke-KgConfigure {
    # Before anything is changed.
    Assert-KgLicenseKeyParameters
    foreach ($name in 'InstallDir', 'ConfigDir', 'DataDir', 'LogDir') {
        if (-not (Get-Variable -Name $name -ValueOnly)) { throw "-$name is required." }
    }
    Set-KgService
    Set-KgPermissions
    Open-KgLogFile
    Register-KgEventSource
    # The key that the installer checked; a failure here is a failed configuration (exit 2) once the rest is done.
    $licenseOk = Invoke-KgLicenseKeyStepSafely
    $pepperOk = Set-KgPepper
    $configOk = Set-KgConfiguration
    $configPath = Join-Path $ConfigDir 'appsettings.json'
    $facts = $null
    if ($configOk) {
        try { $facts = Get-KgConfigFacts ([System.IO.File]::ReadAllText($configPath)) }
        catch { Write-KgLog "The configuration could not be read as JSON: $($_.Exception.Message)" }
    }
    if ($facts) { Set-KgDevelopmentKeys $facts.DevelopmentKeyVariables }
    if ($Firewall) {
        if ($facts) { Set-KgFirewall $facts.Ports }
        else { Write-KgLog 'The firewall rule was not changed: the ports are not known without a readable configuration.' }
    }
    # A licence key failure is exit code 2, before any other failure; the configuration is still validated.
    $failed = if ($licenseOk) { 1 } else { 2 }
    if (-not ($pepperOk -and $configOk)) { return $failed }

    if ($facts) { Set-KgChildEnvironment $facts.DevelopmentKeyVariables } else { $script:ChildEnvironment = @{} }
    try { $r = Invoke-KgProcess -File (Join-Path $InstallDir $script:ServerExe) -Arguments @('config', 'validate', '--contentRoot', $ConfigDir.TrimEnd('\')) -ChildEnvironment }
    finally { $script:ChildEnvironment = @{} }
    if ($r.ExitCode -ne 0) { Add-KgMessage 'ConfigInvalid' @($script:LogFile); return $failed }
    Add-KgMessage 'ConfigValid'
    if (-not $licenseOk) { return 2 }
    return 0
}

function Invoke-KgStart {
    $service = Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue
    if ($null -eq $service) { Add-KgMessage 'ServiceNotInstalled'; return 1 }
    try { Start-Service -Name $script:ServiceName -ErrorAction Stop } catch { Write-KgLog "Start-Service: $($_.Exception.Message)" }
    if (Wait-KgServiceState 'Running' 60) {
        # The gateway stops itself when the key store cannot be opened; give it a moment to do so.
        Start-Sleep -Seconds 5
        if ((Get-Service -Name $script:ServiceName).Status.ToString() -eq 'Running') { Add-KgMessage 'ServiceStarted'; return 0 }
    }
    Add-KgMessage 'ServiceStartFailed' @($script:LogFile)
    return 1
}

function Invoke-KgRemove {
    [void] (Invoke-KgStop)
    if ($null -ne (Get-KgService)) {
        # The development key of an evaluation configuration lives only in the service's Environment value, which is
        # deleted with the service; the data it protects is kept and cannot be opened without it.
        $variables = @($script:DevelopmentKeyVariable)
        $configPath = if ($ConfigDir) { Join-Path $ConfigDir 'appsettings.json' } else { $null }
        if ($configPath -and (Test-Path -LiteralPath $configPath -PathType Leaf)) {
            try { $variables += @((Get-KgConfigFacts ([System.IO.File]::ReadAllText($configPath))).DevelopmentKeyVariables) }
            catch { Write-KgLog "The configuration could not be read as JSON: $($_.Exception.Message)" }
        }
        # Plain assignment: the function returns its array as one object (return , ...); @(...) would nest it.
        [string[]] $names = Get-KgServiceDevelopmentKeyNames $variables
        if ($names.Count -gt 0) {
            Write-KgLog "The service has the development key variable(s) $($names -join ', '); the key is deleted with the service and the evaluation data in '$DataDir' cannot be opened by a new installation."
            Add-KgMessage 'DevelopmentKeyRemoved' @(($names -join ', '), $DataDir)
        }
        [void] (Invoke-KgSc @('delete', $script:ServiceName) -AllowFailure)
        Add-KgMessage 'ServiceRemoved'
    }
    $rules = @(Get-NetFirewallRule -Name $script:FirewallRule -ErrorAction SilentlyContinue) + @(Get-NetFirewallRule -Group $script:FirewallRule -ErrorAction SilentlyContinue)
    if ($rules.Count -gt 0) { $rules | Remove-NetFirewallRule -ErrorAction SilentlyContinue; Add-KgMessage 'FirewallRemoved' }
    if ([System.Diagnostics.EventLog]::SourceExists($script:EventSource)) {
        [System.Diagnostics.EventLog]::DeleteEventSource($script:EventSource)
        Write-KgLog "Event Log source '$($script:EventSource)' removed."
    }
    return 0
}

# Lists the processes of one account: WTSEnumerateProcesses returns the user of every process as the system recorded
# it, so no process or token has to be opened (a process can deny that to administrators). A process is ended through
# a handle opened before it is listed again: while the handle is open its ID cannot be given to another process, so
# the second listing says whether the opened process runs as the account.
$script:ProcessListSource = @"
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

public static class KgSetupProcesses
{
    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo { public int SessionId; public int ProcessId; public IntPtr ProcessName; public IntPtr UserSid; }

    [DllImport("wtsapi32.dll", EntryPoint = "WTSEnumerateProcessesW", SetLastError = true)]
    private static extern bool WTSEnumerateProcesses(IntPtr server, int reserved, int version, out IntPtr info, out int count);
    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr memory);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(int access, bool inherit, int processId);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(IntPtr process, int exitCode);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int WaitForSingleObject(IntPtr handle, int milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    private const int ProcessTerminate = 0x0001;
    private const int ProcessQueryLimitedInformation = 0x1000;
    private const int Synchronize = 0x00100000;
    private const int ErrorInvalidParameter = 87;

    // A handle to the process with this ID that can end it, or IntPtr.Zero when no process has the ID (any more).
    // Throws when the process exists but cannot be opened.
    public static IntPtr Open(int processId)
    {
        IntPtr handle = OpenProcess(ProcessTerminate | ProcessQueryLimitedInformation | Synchronize, false, processId);
        if (handle != IntPtr.Zero) return handle;
        int error = Marshal.GetLastWin32Error();
        if (error == ErrorInvalidParameter) return IntPtr.Zero;
        throw new Win32Exception(error);
    }

    // Ends the process of the handle and waits up to Milliseconds for it; true when it has ended.
    public static bool Terminate(IntPtr handle, int milliseconds)
    {
        if (!TerminateProcess(handle, 1)) throw new Win32Exception(Marshal.GetLastWin32Error());
        return WaitForSingleObject(handle, milliseconds) == 0;
    }

    public static void Close(IntPtr handle)
    {
        if (handle != IntPtr.Zero) CloseHandle(handle);
    }

    public static int[] GetProcessIds(string sid)
    {
        IntPtr info;
        int count;
        if (!WTSEnumerateProcesses(IntPtr.Zero, 0, 1, out info, out count)) throw new Win32Exception(Marshal.GetLastWin32Error());
        List<int> result = new List<int>();
        try
        {
            int size = Marshal.SizeOf(typeof(ProcessInfo));
            for (int i = 0; i < count; i++)
            {
                ProcessInfo process = (ProcessInfo)Marshal.PtrToStructure(new IntPtr(info.ToInt64() + (long)i * size), typeof(ProcessInfo));
                if (process.UserSid == IntPtr.Zero) continue;
                if (string.Equals(new SecurityIdentifier(process.UserSid).Value, sid, StringComparison.OrdinalIgnoreCase)) result.Add(process.ProcessId);
            }
        }
        finally { WTSFreeMemory(info); }
        return result.ToArray();
    }
}
"@

function Get-KgAccountProcessIds([string] $Sid) {
    <# The IDs of the running processes whose user is Sid. #>
    if (-not ('KgSetupProcesses' -as [type])) { Add-Type -TypeDefinition $script:ProcessListSource }
    return @([KgSetupProcesses]::GetProcessIds($Sid))
}

function Stop-KgAccountProcesses {
    <# Ends every process that runs as Sid, and lists them again until none is left (a process can start another while
       the others are ended), at most Rounds times. Returns $true when none is left. List (tests only) replaces
       Get-KgAccountProcessIds for finding the processes. Each process is opened first and ended through that handle,
       and only when the account's processes, listed again while the handle is open (Get-KgAccountProcessIds), still
       include its ID: the handle keeps the ID from being given to another process, so a process that ended after the
       first listing and whose ID was reused is never ended. #>
    param([string] $Sid, [int] $Rounds = 20, [scriptblock] $List)
    if (-not $List) { $List = { param([string] $AccountSid) Get-KgAccountProcessIds $AccountSid } }
    # Administrators may end any process with the debug privilege, also one that denies them access.
    try { [System.Diagnostics.Process]::EnterDebugMode() } catch { Write-KgLog "The debug privilege is not available: $($_.Exception.Message)" }
    if (-not ('KgSetupProcesses' -as [type])) { Add-Type -TypeDefinition $script:ProcessListSource }
    for ($round = 0; $round -lt $Rounds; $round++) {
        $ids = @(& $List $Sid)
        if ($ids.Count -eq 0) { return $true }
        foreach ($id in $ids) {
            $handle = [IntPtr]::Zero
            try {
                $handle = [KgSetupProcesses]::Open([int] $id)
                if ($handle -eq [IntPtr]::Zero) { Write-KgLog "Process $id has ended."; continue }
                if (@(Get-KgAccountProcessIds $Sid) -notcontains [int] $id) {
                    Write-KgLog "Process $id does not run as the service account (any more); it is not ended."
                    continue
                }
                Write-KgLog "Ending process $id, which runs as the service account."
                if (-not [KgSetupProcesses]::Terminate($handle, 5000)) { Write-KgLog "Process $id has not ended yet." }
            }
            catch { Write-KgLog "Process $id could not be ended: $($_.Exception.Message)" }
            finally { [KgSetupProcesses]::Close($handle) }
        }
    }
    return (@(& $List $Sid).Count -eq 0)
}

function Remove-KgTree([string] $Path, [scriptblock] $OnListed) {
    <# Deletes a folder and everything in it without following links: a link (junction, symbolic link, mount point) is
       deleted itself, never what it points to. Remove-Item -Recurse is not used: in Windows PowerShell 5.1 it follows
       junctions.
       A folder is listed together with the attributes of its entries (one call, so each entry's attributes are those
       of the entry itself when it was listed), and an entry listed as a link is never entered. Because a folder could
       be replaced by a link between two steps, the folder and every folder between it and Path are checked again
       (none may be a link) after each listing, before each deletion and before each folder is deleted: if one was
       replaced, the listing may be that of the link's target, so it is dropped and nothing below that folder is
       touched; the link itself is deleted when its turn comes. Folders are deleted last, children first, with
       RemoveDirectory, which removes a link itself and fails on a folder that is not empty.
       OnListed (tests only) runs after each folder is listed, with the folder's path.
       These checks narrow the time in which a folder could be swapped, but cannot close it: Invoke-KgPurge first ends
       every process that could change the tree, so that only administrators can while it is deleted. #>
    $readOnly = [System.IO.FileAttributes]::ReadOnly
    $directoryFlag = [System.IO.FileAttributes]::Directory
    $remove = {
        # Deletes one item by its current attributes: a link itself, a file, or an empty folder.
        param([string] $Item, $Attributes)
        if ($null -eq $Attributes) { return }
        $isDirectory = ($Attributes -band $directoryFlag) -ne 0
        if (Test-KgIsLink $Attributes) {
            # RemoveDirectory and DeleteFile remove the link, not its target.
            if ($isDirectory) { [System.IO.Directory]::Delete($Item, $false) } else { [System.IO.File]::Delete($Item) }
            return
        }
        if (($Attributes -band $readOnly) -ne 0) { [System.IO.File]::SetAttributes($Item, ($Attributes -band (-bnot $readOnly))) }
        if ($isDirectory) { [System.IO.Directory]::Delete($Item, $false) } else { [System.IO.File]::Delete($Item) }
    }
    $attributes = Get-KgItemAttributes $Path
    if ($null -eq $attributes) { return }
    if ((Test-KgIsLink $attributes) -or ($attributes -band $directoryFlag) -eq 0) { & $remove $Path $attributes; return }
    $root = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    $intact = {
        # Whether Folder and every folder up to the root of the tree are still folders, not links.
        param([string] $Folder)
        $p = $Folder
        while ($p) {
            $a = Get-KgItemAttributes $p
            if ($null -eq $a -or (Test-KgIsLink $a) -or ($a -band $directoryFlag) -eq 0) { return $false }
            if ([string]::Equals($p, $root, [StringComparison]::OrdinalIgnoreCase)) { return $true }
            $p = [System.IO.Path]::GetDirectoryName($p)
        }
        return $false
    }
    $directories = New-Object System.Collections.Generic.List[string]
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($root)
    while ($stack.Count -gt 0) {
        $current = $stack.Pop()
        $parent = [System.IO.Path]::GetDirectoryName($current)
        if ($current -ne $root -and -not (& $intact $parent)) { continue }
        $now = Get-KgItemAttributes $current
        if ($null -eq $now) { continue }
        if ((Test-KgIsLink $now) -or ($now -band $directoryFlag) -eq 0) { & $remove $current $now; continue }
        $entries = (New-Object System.IO.DirectoryInfo($current)).GetFileSystemInfos()
        if ($OnListed) { & $OnListed $current }
        # Replaced by a link while it was listed: the entries may be those of another folder.
        if (-not (& $intact $current)) { $directories.Add($current); continue }
        $now = Get-KgItemAttributes $current
        if (($now -band $readOnly) -ne 0) { [System.IO.File]::SetAttributes($current, ($now -band (-bnot $readOnly))) }
        $directories.Add($current)
        foreach ($entry in $entries) {
            $listed = $entry.Attributes
            if (-not (Test-KgIsLink $listed) -and ($listed -band $directoryFlag) -ne 0) { $stack.Push($entry.FullName); continue }
            if (-not (& $intact $current)) { break }
            $again = Get-KgItemAttributes $entry.FullName
            if ($null -eq $again) { continue }
            # Listed as a link or a file and a folder now: it is entered (and checked) like any other folder.
            if (-not (Test-KgIsLink $again) -and ($again -band $directoryFlag) -ne 0) { $stack.Push($entry.FullName); continue }
            & $remove $entry.FullName $again
        }
    }
    # Children before their parents (reverse discovery order); each is empty by now. A folder that was replaced by a
    # link meanwhile is removed as a link (the folder it points to is not touched); nothing below a replaced folder is.
    for ($i = $directories.Count - 1; $i -ge 0; $i--) {
        $folder = $directories[$i]
        if ($folder -ne $root -and -not (& $intact ([System.IO.Path]::GetDirectoryName($folder)))) { continue }
        & $remove $folder (Get-KgItemAttributes $folder)
    }
}

function Invoke-KgPurge {
    # Only SYSTEM, the Administrators and the service account can change the configuration and log folders (the
    # service account modifies the log folder). A process of the service account, the service or one it started, could
    # swap a folder for a junction between a check and a deletion and so have files elsewhere deleted. So the service is
    # stopped and every process that runs as its account is ended first: then only administrators can change the
    # folders while they are deleted, and the account has no process left that holds a handle to them. When that fails,
    # nothing is deleted.
    $dirs = @(@($ConfigDir, $LogDir) | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
    if ($dirs.Count -eq 0) { return 0 }
    $service = Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue
    $stopped = ($null -eq $service) -or ((Invoke-KgStop) -eq 0)
    if (-not $stopped -or -not (Stop-KgAccountProcesses (Get-KgServiceSid))) {
        Write-KgLog 'The service or a process of the service account is still running; nothing is deleted.'
        foreach ($dir in $dirs) { Add-KgMessage 'PurgeBusy' @($dir) }
        return 0
    }
    # The data folder is never deleted: a folder that is or contains it is kept (full paths, case-insensitive; links
    # are refused below, so the paths cannot lead elsewhere).
    foreach ($dir in $dirs) {
        if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { continue }
        if ($DataDir -and (Test-KgPathInside $DataDir $dir)) {
            Write-KgLog "$dir contains the data folder; it is not deleted."
            continue
        }
        $links = @(Get-KgUntrustedItems $dir $null)
        if ($links.Count -gt 0) {
            Write-KgLog "$dir contains the link '$($links[0].Path)'; it is not deleted."
            Add-KgMessage 'PurgeRefused' @($dir)
            continue
        }
        Write-KgLog "Deleting $dir."
        # setup.log is closed before its folder is deleted; later lines are only shown.
        if (Test-KgPathInside $LogDir $dir) { Close-KgLogFile }
        Remove-KgTree $dir
        Add-KgMessage 'Purged' @($dir)
    }
    return 0
}

# --------------------------------------------------------------------------------------------- entry point

if (-not $Action) { return }

$exitCode = 2
try {
    # setup.log is written only into a verified log folder: Prepare opens it after its checks and the lock; the other
    # actions open it when the folder is not a link and is owned by an administrator.
    if ($Action -ne 'Prepare') { Open-KgLogFile }
    Write-KgLog "kg-setup $Action (install '$InstallDir', config '$ConfigDir', data '$DataDir', logs '$LogDir', firewall $([bool] $Firewall), firewall public $([bool] $FirewallPublic), fresh $([bool] $Fresh), licence key file '$LicenseKeyFile', retire licence key $([bool] $RetireLicenseKey))"
    # The last output of an action is its exit code.
    $result = switch ($Action) {
        'Prepare' { Invoke-KgPrepare }
        'Stop' { Invoke-KgStop }
        'Configure' { Invoke-KgConfigure }
        'Start' { Invoke-KgStart }
        'Remove' { Invoke-KgRemove }
        'Purge' { Invoke-KgPurge }
    }
    $exitCode = [int] (@($result) | Select-Object -Last 1)
}
catch {
    Write-KgLog "ERROR: $($_.Exception.Message)"
    Write-KgLog "  at $($_.InvocationInfo.PositionMessage -replace "`r?`n", ' ')"
    Add-KgMessage 'Failed' @($_.Exception.Message)
    $exitCode = 2
}
finally {
    if ($InitArgsFile -and (Test-Path -LiteralPath $InitArgsFile)) { Remove-Item -LiteralPath $InitArgsFile -Force -ErrorAction SilentlyContinue }
    Save-KgMessages
}
Write-KgLog "kg-setup $Action finished with exit code $exitCode."
Close-KgLogFile
exit $exitCode
