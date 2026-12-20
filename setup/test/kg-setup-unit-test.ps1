<#
.SYNOPSIS
    Unit tests of setup/Windows/kg-setup.ps1 that need no elevation (Windows PowerShell 5.1 and PowerShell 7).
.DESCRIPTION
    Command-line quoting (checked against CommandLineToArgvW), the service command line, the folder permission rules
    (applied to a temporary folder with the current user instead of the service account), the folder safety check,
    the 'config init' argument building, the configuration reader (ports, development key variables), the message
    file format, setup.log through one held handle, the firewall profiles, the service privileges, deletion without
    following links, and the Stop and Purge actions where no service is installed.
    windows-installer-test.ps1 runs this file with both PowerShell editions.
.PARAMETER ServerPath
    Optional KeysGateway.Server.exe of a stage; when given, the configuration reader is also tested on a file written
    by 'config init'.
#>
[CmdletBinding()]
param([string] $ServerPath)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$helper = Join-Path (Split-Path -Parent $PSScriptRoot) 'Windows\kg-setup.ps1'
. $helper

$script:failures = New-Object System.Collections.Generic.List[string]
function Check([string] $Name, [bool] $Condition, [string] $Detail = '') {
    if ($Condition) { Write-Host "  ok   $Name" }
    else { Write-Host "  FAIL $Name $Detail"; $script:failures.Add($Name) }
}

# Fixtures that must be owned by a non-administrator. Elevated, new items are owned by BUILTIN\Administrators, so the
# owner is set explicitly to the current user, which any user (elevated or not) may make the owner of its own items.
function Set-TestOwner([string] $Path, [string] $Sid) {
    $owner = New-Object System.Security.Principal.SecurityIdentifier($Sid)
    $items = @(Get-Item -LiteralPath $Path -Force) + @(Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue)
    foreach ($item in $items) {
        # Unelevated the owner is already the current user, and rewriting it would need WRITE_OWNER, which the owner of
        # an item does not have by default.
        if ((Get-TestOwner $item.FullName) -eq $Sid) { continue }
        # A new security object with only the owner set: only the owner is written (Set-Acl would write the SACL too,
        # which needs SeSecurityPrivilege).
        $security = if ($item -is [System.IO.DirectoryInfo]) { New-Object System.Security.AccessControl.DirectorySecurity } else { New-Object System.Security.AccessControl.FileSecurity }
        $security.SetOwner($owner)
        if ($item.PSObject.Methods['SetAccessControl']) { $item.SetAccessControl($security) }
        else { [System.IO.FileSystemAclExtensions]::SetAccessControl($item, $security) }
    }
}
function Get-TestOwner([string] $Path) {
    return (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
}
function Test-TestOwnedBy([string] $Path, [string] $Sid) {
    $items = @(Get-Item -LiteralPath $Path -Force) + @(Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue)
    return @($items | Where-Object { (Get-TestOwner $_.FullName) -ne $Sid }).Count -eq 0
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class KgArgv {
    [DllImport("shell32.dll", SetLastError = true)]
    static extern IntPtr CommandLineToArgvW([MarshalAs(UnmanagedType.LPWStr)] string cmdLine, out int numArgs);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr hMem);
    public static string[] Split(string commandLine) {
        int count;
        IntPtr argv = CommandLineToArgvW("x.exe " + commandLine, out count);
        try {
            string[] result = new string[count - 1];
            for (int i = 1; i < count; i++) result[i - 1] = Marshal.PtrToStringUni(Marshal.ReadIntPtr(argv, i * IntPtr.Size));
            return result;
        } finally { LocalFree(argv); }
    }
}
'@

Write-Host "kg-setup.ps1 unit tests (PowerShell $($PSVersionTable.PSVersion))"

# Quoting.
$samples = @('plain', 'with space', 'C:\Program Files\KeysGateway', 'D:\', 'trailing\\', 'quote"inside', '"C:\a b\x.exe" --contentRoot "C:\c d"', '', 'ä ö ü')
$line = ConvertTo-KgCommandLine $samples
$parsed = [KgArgv]::Split($line)
Check 'command line quoting round-trips through CommandLineToArgvW' (($parsed -join '|') -eq ($samples -join '|')) $line
Check 'a plain argument is not quoted' ((ConvertTo-KgArgument 'config') -eq 'config')

# Service command line.
$binary = Get-KgServiceBinaryPath 'C:\Program Files\KeysGateway\' 'C:\ProgramData\KeysGateway\config'
Check 'service command line' ($binary -eq '"C:\Program Files\KeysGateway\KeysGateway.Server.exe" --contentRoot "C:\ProgramData\KeysGateway\config"') $binary

# Service SID, computed before the service exists.
Check 'service SID of TrustedInstaller computed' ((Get-KgServiceSidFor 'TrustedInstaller') -eq 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$shown = (& sc.exe showsid KeysGateway) -join ' '
Check 'service SID of KeysGateway equals sc.exe showsid' ($shown -match [regex]::Escape((Get-KgServiceSidFor 'KeysGateway'))) $shown

# Service privileges (sc.exe privs): no SeImpersonatePrivilege or other token privilege beyond these two.
Check 'service privileges: SeChangeNotifyPrivilege and SeCreateGlobalPrivilege only' (($script:ServicePrivileges -join '/') -eq 'SeChangeNotifyPrivilege/SeCreateGlobalPrivilege') ($script:ServicePrivileges -join '/')

# Firewall profiles: Domain and Private by default, Public only when asked for.
Check 'firewall profiles: Domain and Private by default' ((Get-KgFirewallProfiles $false) -eq 'Domain, Private') (Get-KgFirewallProfiles $false)
Check 'firewall profiles: Public with -FirewallPublic' ((Get-KgFirewallProfiles $true) -eq 'Domain, Private, Public') (Get-KgFirewallProfiles $true)
Check 'only Public networks are detected (cloud VM)' ((Test-KgOnlyPublicNetworks @('Public')) -and (Test-KgOnlyPublicNetworks @('Public', 'Public')))
Check 'a Private or domain network is not only Public' (-not (Test-KgOnlyPublicNetworks @('Public', 'Private')) -and -not (Test-KgOnlyPublicNetworks @('DomainAuthenticated')))
Check 'no known network is not only Public' (-not (Test-KgOnlyPublicNetworks @()))
$categories = @(Get-KgNetworkCategories)
Check 'the network categories of this computer can be read' (@($categories | Where-Object { @('Public', 'Private', 'DomainAuthenticated') -notcontains $_ }).Count -eq 0) ($categories -join ', ')

# Permission rules.
$sid = 'S-1-5-80-1'
$config = Get-KgAclSpec 'config' $sid
$data = Get-KgAclSpec 'data' $sid
$logs = Get-KgAclSpec 'logs' $sid
Check 'config: SYSTEM, Administrators full; service read' ((($config | ForEach-Object { "$($_.Sid)=$($_.Rights)" }) -join ';') -eq "S-1-5-18=FullControl;S-1-5-32-544=FullControl;$sid=ReadAndExecute")
Check 'data: service modify' (@($data | Where-Object { $_.Sid -eq $sid -and $_.Rights -eq 'Modify' }).Count -eq 1)
Check 'logs: service modify' (@($logs | Where-Object { $_.Sid -eq $sid -and $_.Rights -eq 'Modify' }).Count -eq 1)
Check 'no rule for Users (S-1-5-32-545) on config, data or logs' (@(($config + $data + $logs) | Where-Object { $_.Sid -eq 'S-1-5-32-545' }).Count -eq 0)
$app = Get-KgAclSpec 'app' $sid
Check 'installation folder: SYSTEM, Administrators full; Users and service read' ((($app | ForEach-Object { "$($_.Sid)=$($_.Rights)" }) -join ';') -eq "S-1-5-18=FullControl;S-1-5-32-544=FullControl;S-1-5-32-545=ReadAndExecute;$sid=ReadAndExecute")
Check 'path inside: same folder, child, case, no prefix match' ((Test-KgPathInside 'C:\A\b' 'c:\a') -and (Test-KgPathInside 'C:\A' 'C:\A\') -and -not (Test-KgPathInside 'C:\AB' 'C:\A'))

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('kg-setup-unit-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $rules = @([pscustomobject]@{ Sid = 'S-1-5-18'; Rights = 'FullControl' }, [pscustomobject]@{ Sid = $me; Rights = 'FullControl' })
    $dir = Join-Path $work 'acl'
    New-Item -ItemType Directory -Path $dir | Out-Null
    $child = Join-Path $dir 'child.txt'
    Set-Content -LiteralPath $child -Value 'x'
    Set-KgDirectoryAcl -Path $dir -Rules $rules
    $problems = @(Test-KgDirectoryAcl -Path $dir -Rules $rules)
    Check 'applied ACL: protected, exactly the given rules' ($problems.Count -eq 0) ($problems -join '; ')
    $childAcl = Get-Acl -LiteralPath $child
    $childSids = @($childAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique)
    Check 'an existing file inherits the new rules only' ((@($childSids | Sort-Object) -join ',') -eq (@(@('S-1-5-18', $me) | Sort-Object) -join ',')) ($childSids -join ',')
    Set-KgDirectoryAcl -Path $dir -Rules ($rules + @([pscustomobject]@{ Sid = 'S-1-5-32-545'; Rights = 'Read' }))
    $problems = @(Test-KgDirectoryAcl -Path $dir -Rules $rules)
    Check 'the ACL check reports an extra Users entry' (@($problems | Where-Object { $_ -match 'S-1-5-32-545' }).Count -eq 1) ($problems -join '; ')

    # Folder safety.
    Check 'a drive root is refused' ($null -ne (Test-KgSafeDirectory 'C:\'))
    Check 'a UNC path is refused' ($null -ne (Test-KgSafeDirectory '\\server\share\kg'))
    Check 'a relative path is refused' ($null -ne (Test-KgSafeDirectory 'data'))
    Check 'the Windows folder is refused' ($null -ne (Test-KgSafeDirectory (Join-Path $env:SystemRoot 'KeysGateway')))
    Check 'ProgramData itself is refused' ($null -ne (Test-KgSafeDirectory $env:ProgramData))
    Check 'ProgramData\KeysGateway\data is accepted' ($null -eq (Test-KgSafeDirectory (Join-Path $env:ProgramData 'KeysGateway\data')))
    Check 'D:\KeysGateway\data is accepted' ($null -eq (Test-KgSafeDirectory 'D:\KeysGateway\data'))
    $profiles = Split-Path -Parent $env:PUBLIC
    Check 'a user profile is refused' ($null -ne (Test-KgSafeDirectory (Join-Path $profiles 'bob')))
    Check 'a folder inside a user profile is refused' ($null -ne (Test-KgSafeDirectory (Join-Path $profiles 'bob\kg')))
    Check 'another ProgramData folder is refused' ($null -ne (Test-KgSafeDirectory (Join-Path $env:ProgramData 'Microsoft')))
    Check 'ProgramData\KeysGateway itself is accepted' ($null -eq (Test-KgSafeDirectory (Join-Path $env:ProgramData 'KeysGateway')))
    Check 'a Program Files folder is refused' ($null -ne (Test-KgSafeDirectory (Join-Path $env:ProgramFiles 'Other')))
    Check 'the installation folder in Program Files is accepted when allowed' ($null -eq (Test-KgSafeDirectory (Join-Path $env:ProgramFiles 'KeysGateway') @((Join-Path $env:ProgramFiles 'KeysGateway'))))

    # Planted items: owners and links.
    $planted = Join-Path $work 'planted'
    New-Item -ItemType Directory -Path (Join-Path $planted 'sub') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $planted 'sub\appsettings.json') -Value '{}'
    $target = Join-Path $work 'link-target'
    New-Item -ItemType Directory -Path $target | Out-Null
    Set-Content -LiteralPath (Join-Path $target 'inside.txt') -Value 'x'
    Set-TestOwner $planted $me
    Check 'fixture: the planted items are owned by the current user' (Test-TestOwnedBy $planted $me) (Get-TestOwner $planted)
    $items = @(Get-KgUntrustedItems $planted @('S-1-5-18', 'S-1-5-32-544'))
    Check 'items owned by a non-administrator are reported' ($items.Count -ge 3 -and @($items | Where-Object { $_.Reason -like 'owner *' }).Count -eq $items.Count) (($items | ForEach-Object { "$($_.Path) $($_.Reason)" }) -join '; ')
    $items = @(Get-KgUntrustedItems $planted @('S-1-5-18', 'S-1-5-32-544', $me))
    Check 'items of a trusted owner are not reported' ($items.Count -eq 0)
    & cmd.exe /c mklink /J (Join-Path $planted 'junction') $target | Out-Null
    $items = @(Get-KgUntrustedItems $planted @('S-1-5-18', 'S-1-5-32-544', $me))
    Check 'a junction is reported as a link and not followed' ($items.Count -eq 1 -and $items[0].Reason -eq 'link' -and $items[0].Path -like '*\junction') (($items | ForEach-Object { "$($_.Path) $($_.Reason)" }) -join '; ')
    $items = @(Get-KgUntrustedItems $planted $null)
    Check 'without owners only links are reported' ($items.Count -eq 1 -and $items[0].Reason -eq 'link')
    $message = ''
    try { Set-KgDirectoryAcl -Path $planted -Rules $rules } catch { $message = $_.Exception.Message }
    Check 'permissions are not applied to a folder that contains a link' ($message -match 'link')
    $message = ''
    try { Set-KgDirectoryAcl -Path (Join-Path $planted 'junction') -Rules $rules } catch { $message = $_.Exception.Message }
    Check 'permissions are not applied to a link' ($message -match 'link')
    # (The parent exists: unelevated, a missing parent would be created readable only, see Get-KgAncestorSpec.)
    New-Item -ItemType Directory -Path (Join-Path $work 'new') | Out-Null
    $newFolder = Join-Path $work 'new\protected'
    Set-KgDirectoryAcl -Path $newFolder -Rules $rules
    $problems = @(Test-KgDirectoryAcl -Path $newFolder -Rules $rules)
    Check 'a new folder is created with its protected ACL' ((Test-Path -LiteralPath $newFolder) -and $problems.Count -eq 0) ($problems -join '; ')
    # A folder owned by an account that is not trusted (here: the current user, left out of the trusted owners) is
    # refused before its ACL is touched, as a folder planted after the planted-folder check would be.
    $foreign = Join-Path $work 'foreign'
    New-Item -ItemType Directory -Path $foreign | Out-Null
    Set-TestOwner $foreign $me
    $before = (Get-Acl -LiteralPath $foreign).Sddl
    $message = ''
    try { Set-KgDirectoryAcl -Path $foreign -Rules $rules -TrustedOwners @('S-1-5-18', 'S-1-5-32-544') } catch { $message = $_.Exception.Message }
    Check 'a folder owned by an untrusted account is refused and its ACL is left alone' ($message -match 'owned by another account' -and (Get-Acl -LiteralPath $foreign).Sddl -eq $before) $message
    $message = ''
    try { Set-KgDirectoryAcl -Path $foreign -Rules $rules } catch { $message = $_.Exception.Message }
    Check 'a folder of a trusted owner gets the ACL and is read back' ($message -eq '' -and @(Test-KgDirectoryAcl -Path $foreign -Rules $rules).Count -eq 0) $message

    $ancestorSpec = @(Get-KgAncestorSpec | ForEach-Object { "$($_.Sid)=$($_.Rights)" })
    Check 'missing parents are created with SYSTEM, Administrators full and Users read' (($ancestorSpec -join ';') -eq 'S-1-5-18=FullControl;S-1-5-32-544=FullControl;S-1-5-32-545=ReadAndExecute')

    # Dangling junction (target deleted): found from the item's own attributes.
    $gone = Join-Path $work 'gone-target'
    New-Item -ItemType Directory -Path $gone | Out-Null
    $dangling = Join-Path $work 'dangling'
    & cmd.exe /c mklink /J $dangling $gone | Out-Null
    Remove-Item -LiteralPath $gone -Force
    $items = @(Get-KgUntrustedItems $dangling $null)
    Check 'a dangling junction is reported as a link' ($items.Count -eq 1 -and $items[0].Reason -eq 'link')
    $message = ''
    try { Set-KgDirectoryAcl -Path $dangling -Rules $rules } catch { $message = $_.Exception.Message }
    Check 'permissions are not applied through a dangling junction (and its target is not created)' ($message -match 'link' -and -not (Test-Path -LiteralPath $gone))
    & cmd.exe /c rmdir $dangling

    # A folder that cannot be listed counts as untrusted.
    $closed = Join-Path $work 'closed'
    New-Item -ItemType Directory -Path (Join-Path $closed 'inner') -Force | Out-Null
    Set-KgDirectoryAcl -Path $closed -Rules @([pscustomobject]@{ Sid = 'S-1-5-18'; Rights = 'FullControl' })
    $items = @(Get-KgUntrustedItems $closed @('S-1-5-18', 'S-1-5-32-544', $me))
    Check 'a folder that cannot be listed is reported as unreadable' ($items.Count -eq 1 -and $items[0].Reason -eq 'unreadable') (($items | ForEach-Object { "$($_.Path) $($_.Reason)" }) -join '; ')
    & icacls.exe $closed /reset | Out-Null

    # Parents of a custom installation or data folder.
    $anc = Join-Path $work 'anc'
    $mid = Join-Path $anc 'mid'
    New-Item -ItemType Directory -Path $mid -Force | Out-Null
    Set-KgDirectoryAcl -Path $anc -Rules $rules
    Set-TestOwner $anc $me
    Check 'fixture: the parents are owned by the current user' (Test-TestOwnedBy $anc $me) (Get-TestOwner $anc)
    $ancTarget = Join-Path $mid 'target'
    $trustedMe = @('S-1-5-18', 'S-1-5-32-544', $me)
    $problems = @(Get-KgAncestorProblems -Path $ancTarget -TrustedSids $trustedMe -Below $work)
    Check 'parents owned by and writable only by trusted accounts pass' ($problems.Count -eq 0) (($problems | ForEach-Object { "$($_.Path) $($_.Reason)" }) -join '; ')
    $problems = @(Get-KgAncestorProblems -Path (Join-Path $mid 'missing1\missing2\target') -TrustedSids $trustedMe -Below $work)
    Check 'missing parents are not problems' ($problems.Count -eq 0)
    $problems = @(Get-KgAncestorProblems -Path $ancTarget -TrustedSids @('S-1-5-18', 'S-1-5-32-544') -Below $work)
    Check 'a parent owned by a non-administrator is refused' (@($problems | Where-Object { $_.Reason -like 'owner *' }).Count -ge 1)
    Set-KgDirectoryAcl -Path $mid -Rules ($rules + @([pscustomobject]@{ Sid = 'S-1-5-32-545'; Rights = 'Modify' }))
    $problems = @(Get-KgAncestorProblems -Path $ancTarget -TrustedSids $trustedMe -Below $work)
    Check 'a parent that Users may modify (rename) is refused' (@($problems | Where-Object { $_.Path -eq $mid -and $_.Reason -like 'rights S-1-5-32-545*' }).Count -eq 1) (($problems | ForEach-Object { "$($_.Path) $($_.Reason)" }) -join '; ')
    Set-KgDirectoryAcl -Path $mid -Rules ($rules + @([pscustomobject]@{ Sid = 'S-1-5-32-545'; Rights = 'ReadAndExecute' }))
    $problems = @(Get-KgAncestorProblems -Path $ancTarget -TrustedSids $trustedMe -Below $work)
    Check 'a parent that Users may only read passes' ($problems.Count -eq 0)
    $standard = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $problems = @(Get-KgAncestorProblems -Path (Join-Path $env:ProgramFiles 'KeysGateway') -TrustedSids $standard)
    Check 'the default installation folder passes (Program Files)' ($problems.Count -eq 0) (($problems | ForEach-Object { "$($_.Path) $($_.Reason)" }) -join '; ')
    $problems = @(Get-KgAncestorProblems -Path (Join-Path $env:ProgramData 'KeysGateway') -TrustedSids $standard)
    Check 'ProgramData lets Users create folders (why ProgramData\KeysGateway relies on the planted-folder checks instead)' ($problems.Count -ge 1)

    # Overlap of the installation folder with the other folders.
    $savedDirs = @($InstallDir, $ConfigDir, $DataDir, $LogDir)
    $ConfigDir = Join-Path $env:ProgramData 'KeysGateway\config'; $LogDir = Join-Path $env:ProgramData 'KeysGateway\logs'
    $InstallDir = 'D:\KG'; $DataDir = 'D:\KG\data'
    Check 'a data folder inside the installation folder is refused' (-not (Test-KgFolders))
    $InstallDir = 'D:\KG\app'; $DataDir = 'D:\KG'
    Check 'an installation folder inside the data folder is refused' (-not (Test-KgFolders))
    $InstallDir = Join-Path $env:ProgramData 'KeysGateway\config\app'; $DataDir = 'D:\KGdata'
    Check 'an installation folder inside the configuration folder is refused' (-not (Test-KgFolders))

    # setup.log: only into a log folder owned by an administrator.
    $LogDir = Join-Path $work 'userlogs'
    New-Item -ItemType Directory -Path $LogDir | Out-Null
    Set-TestOwner $LogDir $me
    Check 'fixture: the user log folder is owned by the current user' ((Get-TestOwner $LogDir) -eq $me) (Get-TestOwner $LogDir)
    Open-KgLogFile
    Check 'setup.log is not opened in a folder owned by a non-administrator' ($null -eq $script:LogFile -and -not (Test-Path -LiteralPath (Join-Path $LogDir 'setup.log')))
    $InstallDir, $ConfigDir, $DataDir, $LogDir = $savedDirs

    # setup.log through one held handle (an administrator-owned log folder cannot be made unelevated, so the handle is
    # opened here as Open-KgLogFile opens it).
    $heldLog = Join-Path $work 'held-setup.log'
    $stream = New-Object System.IO.FileStream($heldLog, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
    try {
        Check 'setup.log handle: a file of this account is accepted' ($null -eq (Get-KgLogHandleProblem $stream $heldLog)) "$(Get-KgLogHandleProblem $stream $heldLog)"
        $linkName = Join-Path $work 'held-link'
        & cmd.exe /c mklink /J $linkName $target | Out-Null
        Check 'setup.log handle: a name that is a link is refused' ((Get-KgLogHandleProblem $stream $linkName) -match 'link') "$(Get-KgLogHandleProblem $stream $linkName)"
        & cmd.exe /c rmdir $linkName
        $script:LogStream = $stream
        $script:LogFile = $heldLog
        Write-KgLog 'line written through the held handle'
        $replaced = $true
        try { Remove-Item -LiteralPath $heldLog -Force -ErrorAction Stop } catch { $replaced = $false }
        Check 'setup.log handle: the file cannot be deleted (or replaced) while it is held' (-not $replaced)
        $renamed = $true
        try { [System.IO.File]::Move($heldLog, (Join-Path $work 'held-renamed.log')) } catch { $renamed = $false }
        Check 'setup.log handle: the file cannot be renamed while it is held' (-not $renamed)
        $readable = [System.IO.File]::Open($heldLog, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try { $text = (New-Object System.IO.StreamReader($readable)).ReadToEnd() } finally { $readable.Dispose() }
        Check 'setup.log handle: lines are written and flushed at once' ($text -match 'line written through the held handle') $text
    }
    finally { Close-KgLogFile; $stream.Dispose() }
    Check 'setup.log handle: closed' ($null -eq $script:LogStream -and $null -eq $script:LogFile)
    Remove-Item -LiteralPath $heldLog -Force

    # Deletion without following links (Purge; Remove-Item -Recurse follows junctions in Windows PowerShell 5.1).
    $tree = Join-Path $work 'tree'
    New-Item -ItemType Directory -Path (Join-Path $tree 'a\b') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $tree 'a\b\file.txt') -Value 'x'
    Set-Content -LiteralPath (Join-Path $tree 'readonly.txt') -Value 'x'
    Set-ItemProperty -LiteralPath (Join-Path $tree 'readonly.txt') -Name IsReadOnly -Value $true
    & cmd.exe /c mklink /J (Join-Path $tree 'a\junction') $target | Out-Null
    $dangling2 = Join-Path $tree 'dangling'
    $gone2 = Join-Path $work 'gone2'
    New-Item -ItemType Directory -Path $gone2 | Out-Null
    & cmd.exe /c mklink /J $dangling2 $gone2 | Out-Null
    Remove-Item -LiteralPath $gone2 -Force
    Remove-KgTree $tree
    Check 'Remove-KgTree deletes the tree (read-only files, links and a dangling junction included)' (-not (Test-Path -LiteralPath $tree) -and $null -eq (Get-KgItemAttributes $tree))
    Check 'Remove-KgTree does not follow a junction: its target and the files in it are kept' ((Test-Path -LiteralPath $target) -and (Test-Path -LiteralPath (Join-Path $target 'inside.txt')))
    $linkRoot = Join-Path $work 'link-root'
    & cmd.exe /c mklink /J $linkRoot $target | Out-Null
    Remove-KgTree $linkRoot
    Check 'Remove-KgTree on a junction deletes the junction only' ($null -eq (Get-KgItemAttributes $linkRoot) -and (Test-Path -LiteralPath (Join-Path $target 'inside.txt')))

    # A folder replaced by a junction while the tree is deleted (between its check and its listing, or between the
    # listing and the deletion of its files): nothing in the junction's target is deleted.
    $raceTarget = Join-Path $work 'race-target'
    New-Item -ItemType Directory -Path (Join-Path $raceTarget 'b') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $raceTarget 'x.txt') -Value 'keep'
    Set-Content -LiteralPath (Join-Path $raceTarget 'b\file.txt') -Value 'keep'
    foreach ($swapAt in 'a', 'a\b') {
        $race = Join-Path $work 'race'
        New-Item -ItemType Directory -Path (Join-Path $race 'a\b') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $race 'a\x.txt') -Value 'x'
        Set-Content -LiteralPath (Join-Path $race 'a\b\file.txt') -Value 'x'
        $moved = Join-Path $work ('race-moved-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
        $state = @{ Swapped = $false }
        $swap = {
            param([string] $Folder)
            if ($state.Swapped -or $Folder -ne (Join-Path $race $swapAt)) { return }
            $state.Swapped = $true
            [System.IO.Directory]::Move((Join-Path $race 'a'), $moved)
            & cmd.exe /c mklink /J (Join-Path $race 'a') $raceTarget | Out-Null
        }.GetNewClosure()
        $failure = try { Remove-KgTree $race -OnListed $swap; '' } catch { $_.Exception.Message }
        Check "Remove-KgTree: a folder swapped for a junction after listing $swapAt is not followed" ($failure -eq '' -and $state.Swapped -and
            (Test-Path -LiteralPath (Join-Path $raceTarget 'x.txt')) -and (Test-Path -LiteralPath (Join-Path $raceTarget 'b\file.txt'))) $failure
        Check "Remove-KgTree: the swapped-in junction is deleted itself (listing $swapAt)" ($null -eq (Get-KgItemAttributes $race))
        if (Test-Path -LiteralPath $moved) { Remove-KgTree $moved }
    }

    # Data folder of a fresh installation.
    $dataTest = Join-Path $work 'datatest'
    Check 'data folder: missing is usable' (Test-KgDataDirectoryUsable $dataTest)
    New-Item -ItemType Directory -Path $dataTest | Out-Null
    Check 'data folder: empty is usable' (Test-KgDataDirectoryUsable $dataTest)
    Set-Content -LiteralPath (Join-Path $dataTest 'notes.txt') -Value 'x'
    Check 'data folder: other files are not usable' (-not (Test-KgDataDirectoryUsable $dataTest))
    Set-Content -LiteralPath (Join-Path $dataTest 'meta.db') -Value 'x'
    Check 'data folder: a kept database is usable' (Test-KgDataDirectoryUsable $dataTest)

    # Installation folder of a fresh installation (/DIR=C:\Tools must not lose its files or its permissions).
    $appTest = Join-Path $work 'apptest'
    Check 'installation folder: missing is usable' (Test-KgInstallDirUsable $appTest)
    New-Item -ItemType Directory -Path $appTest | Out-Null
    Check 'installation folder: empty is usable' (Test-KgInstallDirUsable $appTest)
    Set-Content -LiteralPath (Join-Path $appTest 'tool.dll') -Value 'x'
    Set-Content -LiteralPath (Join-Path $appTest 'tool.json') -Value 'x'
    Check 'installation folder: other files are not usable' (-not (Test-KgInstallDirUsable $appTest))
    New-Item -ItemType Directory -Path (Join-Path $appTest 'KeysGateway.Server.exe') | Out-Null
    Check 'installation folder: a folder named KeysGateway.Server.exe does not make it usable' (-not (Test-KgInstallDirUsable $appTest))
    Remove-Item -LiteralPath (Join-Path $appTest 'KeysGateway.Server.exe')
    Set-Content -LiteralPath (Join-Path $appTest 'KeysGateway.Server.exe') -Value 'x'
    Check 'installation folder: an earlier installation (KeysGateway.Server.exe) is usable' (Test-KgInstallDirUsable $appTest)

    # Prepare -Fresh refuses a non-empty installation folder before it changes any permission.
    $savedDirs = $InstallDir, $ConfigDir, $DataDir, $LogDir
    $InstallDir = Join-Path $work 'apptools'
    New-Item -ItemType Directory -Path $InstallDir | Out-Null
    Set-Content -LiteralPath (Join-Path $InstallDir 'tool.dll') -Value 'x'
    $ConfigDir = Join-Path $work 'kgroot\config'
    $DataDir = Join-Path $work 'kgroot\data'
    $LogDir = Join-Path $work 'kgroot\logs'
    $aclBefore = (Get-Acl -LiteralPath $InstallDir).Sddl
    $script:Messages.Clear()
    $Fresh = $true
    $code = Invoke-KgPrepare
    $Fresh = $false
    Check 'Prepare -Fresh: a non-empty installation folder is refused (exit 2)' ($code -eq 2) "exit $code"
    Check 'Prepare -Fresh: the message InstallDirNotEmpty names the folder' ($script:Messages -contains "InstallDirNotEmpty|$InstallDir") ($script:Messages -join '; ')
    Check 'Prepare -Fresh: the permissions of the refused folder are unchanged' ((Get-Acl -LiteralPath $InstallDir).Sddl -eq $aclBefore)
    Check 'Prepare -Fresh: the files of the refused folder are kept' (Test-Path -LiteralPath (Join-Path $InstallDir 'tool.dll'))
    $InstallDir, $ConfigDir, $DataDir, $LogDir = $savedDirs
    $script:Messages.Clear()

    # Purge first ends every process of the service account; the processes of an account are found by its SID.
    $selfSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $ownIds = @(Get-KgAccountProcessIds $selfSid)
    Check 'processes of an account: this process is listed under its own user' ($ownIds -contains $PID) ($ownIds -join ',')
    Check 'processes of an account: none for the service account of a service that does not exist' (@(Get-KgAccountProcessIds (Get-KgServiceSidFor 'KgNoSuchService')).Count -eq 0)
    $child = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\ping.exe') -ArgumentList '-n', '60', '127.0.0.1' -WindowStyle Hidden -PassThru
    $listChild = { param([string] $AccountSid) if ($AccountSid -eq $selfSid -and (Get-Process -Id $child.Id -ErrorAction SilentlyContinue)) { $child.Id } }
    Check 'processes of an account: the test process is listed' (@(Get-KgAccountProcessIds $selfSid) -contains $child.Id)
    # An ID listed for the account whose process, opened, does not run as it (as after the listed process ended and
    # its ID was reused): the account's processes are listed again while the handle is open, and it is not ended.
    $otherSid = Get-KgServiceSidFor 'KgNoSuchService'
    $ended = Stop-KgAccountProcesses $otherSid -Rounds 2 -List { param([string] $AccountSid) $child.Id }
    Check 'processes of an account: a listed ID whose process runs as another account is not ended' ((-not $ended) -and -not $child.HasExited) "returned $ended"
    $ended = Stop-KgAccountProcesses $selfSid -List $listChild
    Check 'processes of an account: they are ended' ($ended -and $child.WaitForExit(5000)) "returned $ended"
    $ended = Stop-KgAccountProcesses $selfSid -Rounds 2 -List { param([string] $AccountSid) 4 }
    Check 'processes of an account: a process that cannot be ended is reported' (-not $ended)
    if (-not (Get-Service -Name $script:ServiceName -ErrorAction SilentlyContinue)) {
        $savedDirs = $ConfigDir, $LogDir
        $ConfigDir = Join-Path $work 'purge\config'
        $LogDir = Join-Path $work 'purge\logs'
        New-Item -ItemType Directory -Path $ConfigDir, $LogDir | Out-Null
        Set-Content -LiteralPath (Join-Path $ConfigDir 'appsettings.json') -Value '{}'
        # A process of the service account that cannot be ended (stands in for Stop-KgAccountProcesses).
        $realStop = ${function:Stop-KgAccountProcesses}
        function Stop-KgAccountProcesses { param([string] $Sid) return $false }
        $script:Messages.Clear()
        $code = Invoke-KgPurge
        Check 'Purge: nothing is deleted while a process of the service account runs' ($code -eq 0 -and (Test-Path -LiteralPath (Join-Path $ConfigDir 'appsettings.json')) -and
            ($script:Messages -contains "PurgeBusy|$ConfigDir") -and ($script:Messages -contains "PurgeBusy|$LogDir")) ($script:Messages -join '; ')
        Set-Item -Path Function:\Stop-KgAccountProcesses -Value $realStop
        $script:Messages.Clear()
        $code = Invoke-KgPurge
        Check 'Purge: without such processes the folders are deleted' ($code -eq 0 -and -not (Test-Path -LiteralPath $ConfigDir) -and -not (Test-Path -LiteralPath $LogDir) -and
            ($script:Messages -contains "Purged|$ConfigDir")) ($script:Messages -join '; ')
        $ConfigDir, $LogDir = $savedDirs
        $script:Messages.Clear()
    }
    else { Write-Host '  skip Purge with the real helper (a KeysGateway service is installed)' }

    # Development key names only (never values) from the service's Environment value; no service, no names.
    [string[]] $names = Get-KgServiceDevelopmentKeyNames @('KEYSGATEWAY_DEVELOPMENT_KEY')
    Check 'development key names: names only, never an entry with a value' (@($names | Where-Object { $_ -match '=' }).Count -eq 0)
    # The function returns its array as one object (return , ...): wrapped in @(...) it would nest, and a joined list
    # would read "System.String[]" (the bug the elevated uninstall test found).
    $wrapped = @(Get-KgServiceDevelopmentKeyNames @('KEYSGATEWAY_DEVELOPMENT_KEY'))
    Check 'development key names: one array object, so callers must not wrap it in @()' ($wrapped.Count -eq 1 -and $wrapped[0] -is [array])

    # config init arguments.
    $plan = Get-KgInitArguments -Choices @('--backend', 'development', '--acknowledge-single-copy', '--kmip-port', '5697', '--no-health', '') `
        -ConfigDir 'C:\ProgramData\KeysGateway\config\' -DataDir 'D:\KG Data' -LogDir 'C:\ProgramData\KeysGateway\logs'
    $expected = @('config', 'init', '--out', 'C:\ProgramData\KeysGateway\config\appsettings.json', '--data-dir', 'D:\KG Data',
        '--pepper-file', 'C:\ProgramData\KeysGateway\config\secrets\token-pepper', '--log-file', 'C:\ProgramData\KeysGateway\logs\keysgateway.log',
        '--backend', 'development', '--acknowledge-single-copy', '--kmip-port', '5697', '--no-health')
    Check 'init arguments: fixed paths first, then the choices' (($plan.Arguments -join '|') -eq ($expected -join '|')) ($plan.Arguments -join ' ')
    Check 'init arguments: no copies without -CopyCertificates' (@($plan.Copies).Count -eq 0)
    foreach ($bad in @(@('--force'), @('--out', 'x'), @('--data-dir', 'x'), @('--pepper-file', 'x'), @('--log-file', 'x'), @('--backend'), @('--backend', '--no-kmip'))) {
        $message = ''
        try { $null = Get-KgInitArguments -Choices $bad -ConfigDir 'C:\c' -DataDir 'C:\d' -LogDir 'C:\l' } catch { $message = $_.Exception.Message }
        Check "init arguments refuse $($bad -join ' ')" ($message -ne '')
    }
    $plan = Get-KgInitArguments -Choices @('--server-cert', 'C:\in\server.pem', '--server-key', 'C:\in\server-key.pem', '--client-ca', 'C:\a\ca.pem', '--client-ca', 'C:\b\ca.pem') `
        -ConfigDir 'C:\cfg' -DataDir 'C:\d' -LogDir 'C:\l' -CopyCertificates
    $copies = @($plan.Copies | ForEach-Object { "$($_.Source)>$($_.Destination)" })
    Check 'certificates are copied into config\certs; equal names get a suffix' (($copies -join ';') -eq 'C:\in\server.pem>C:\cfg\certs\server.pem;C:\in\server-key.pem>C:\cfg\certs\server-key.pem;C:\a\ca.pem>C:\cfg\certs\ca.pem;C:\b\ca.pem>C:\cfg\certs\ca-2.pem') ($copies -join ';')
    Check 'the init arguments name the copies' ((@($plan.Arguments) -contains 'C:\cfg\certs\ca-2.pem') -and -not (@($plan.Arguments) -contains 'C:\b\ca.pem'))

    # Configuration reader.
    $text = @'
// a comment with "quotes" and a , before }
{
  "KeysGateway": {
    /* block
       comment */
    "Backends": { "local": { "Protector": { "Type": "Development", "DevelopmentKeyEnvironmentVariable": "KG_DEV_KEY" } } },
    "Kmip": { "Enabled": true, "Address": "0.0.0.0", "Port": 5697, "Note": "http://not-a-comment" },
    "Vault": { "Enabled": true, "Url": "https://0.0.0.0:8210", },
    "Health": { "Enabled": true, "Url": "http://127.0.0.1:8211" },
  },
}
'@
    $facts = Get-KgConfigFacts $text
    Check 'config reader: ports beyond loopback (KMIP, Vault; not the loopback health port)' ((@($facts.Ports) -join ',') -eq '5697,8210') (@($facts.Ports) -join ',')
    Check 'config reader: development key variable' ((@($facts.DevelopmentKeyVariables) -join ',') -eq 'KG_DEV_KEY')
    $facts = Get-KgConfigFacts '{ "KeysGateway": { "Kmip": { "Enabled": false }, "Vault": { "Enabled": true, "Url": "https://[::1]:8200" }, "Health": { "Url": "http://0.0.0.0:9000" } } }'
    Check 'config reader: disabled KMIP and loopback Vault are not opened' ((@($facts.Ports) -join ',') -eq '9000') (@($facts.Ports) -join ',')
    Check 'config reader: no development key variable' (@($facts.DevelopmentKeyVariables).Count -eq 0)
    if ($ServerPath -and (Test-Path -LiteralPath $ServerPath)) {
        $generated = Join-Path $work 'generated.json'
        & $ServerPath config init --out $generated --backend development --data-dir (Join-Path $work 'data') --acknowledge-single-copy --vault-port 8300 | Out-Null
        $facts = Get-KgConfigFacts ([System.IO.File]::ReadAllText($generated))
        Check "config reader on a 'config init' file: KMIP 5696 and Vault 8300 (health is loopback)" ((@($facts.Ports) -join ',') -eq '5696,8300') (@($facts.Ports) -join ',')
        Check "config reader on a 'config init' file: KEYSGATEWAY_DEVELOPMENT_KEY" ((@($facts.DevelopmentKeyVariables) -join ',') -eq 'KEYSGATEWAY_DEVELOPMENT_KEY')
    }

    # Licence key storage (Configure -LicenseKeyFile / -RetireLicenseKey). The key text is test data, never a real key.
    $keyConfig = Join-Path $work 'keyconfig'
    New-Item -ItemType Directory -Path $keyConfig | Out-Null
    Set-KgDirectoryAcl -Path $keyConfig -Rules $rules
    $storedKey = Join-Path $keyConfig 'license.key'
    $oldKey = Join-Path $keyConfig 'license.key.old'
    $keyFiles = @{}
    foreach ($name in 'a', 'b', 'c') {
        $keyFiles[$name] = Join-Path $work "key-$name.key"
        [System.IO.File]::WriteAllText($keyFiles[$name], "TEST-KEY-$name-" + ('Q' * 40) + "`r`n")
    }
    function Get-TestBytes([string] $Path) { if (Test-Path -LiteralPath $Path) { [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($Path)) } else { '' } }
    $script:Messages.Clear()
    $ok = Install-KgLicenseKey -Source $keyFiles['a'] -ConfigDir $keyConfig
    Check 'licence key: the first key is copied to license.key' ($ok -and (Get-TestBytes $storedKey) -eq (Get-TestBytes $keyFiles['a']) -and -not (Test-Path -LiteralPath $oldKey)) "returned $ok"
    Check 'licence key: the message LicenseKeyStored names license.key' ($script:Messages -contains "LicenseKeyStored|$storedKey") ($script:Messages -join '; ')
    if (Test-Path -LiteralPath $storedKey) {
        $keyAcl = Get-Acl -LiteralPath $storedKey
        $explicit = @($keyAcl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))
        $inherited = @($keyAcl.GetAccessRules($false, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Select-Object -Unique | Sort-Object)
        Check 'licence key: no explicit access entries on license.key' ($explicit.Count -eq 0) (($explicit | ForEach-Object { "$($_.IdentityReference) $($_.FileSystemRights)" }) -join '; ')
        Check 'licence key: license.key inherits the configuration folder ACL' (-not $keyAcl.AreAccessRulesProtected -and ($inherited -join ',') -eq ((@('S-1-5-18', $me) | Sort-Object) -join ',')) ($inherited -join ',')
    }
    $script:Messages.Clear()
    $ok = Install-KgLicenseKey -Source $keyFiles['a'] -ConfigDir $keyConfig
    Check 'licence key: the same key again is kept, no license.key.old' ($ok -and (Get-TestBytes $storedKey) -eq (Get-TestBytes $keyFiles['a']) -and -not (Test-Path -LiteralPath $oldKey)) "returned $ok"
    $ok = Install-KgLicenseKey -Source $keyFiles['b'] -ConfigDir $keyConfig
    Check 'licence key: a different key leaves the first as license.key.old' ($ok -and (Get-TestBytes $storedKey) -eq (Get-TestBytes $keyFiles['b']) -and (Get-TestBytes $oldKey) -eq (Get-TestBytes $keyFiles['a'])) "returned $ok"
    $ok = Install-KgLicenseKey -Source $keyFiles['c'] -ConfigDir $keyConfig
    Check 'licence key: a third key replaces license.key.old' ($ok -and (Get-TestBytes $storedKey) -eq (Get-TestBytes $keyFiles['c']) -and (Get-TestBytes $oldKey) -eq (Get-TestBytes $keyFiles['b'])) "returned $ok"
    $logged = ($script:LogBuffer.ToArray() -join "`n")
    Check 'licence key: the rename and the replaced license.key.old are logged' ($logged -match 'license\.key\.old' -and $logged -match 'replaced') ''
    Check 'licence key: no key text in the log or the messages' ($logged -notmatch 'TEST-KEY' -and ($script:Messages -join ' ') -notmatch 'TEST-KEY')
    $script:Messages.Clear()
    $ok = Move-KgLicenseKeyAside -ConfigDir $keyConfig
    Check 'licence key: Move-KgLicenseKeyAside renames license.key to license.key.old' ($ok -and -not (Test-Path -LiteralPath $storedKey) -and (Get-TestBytes $oldKey) -eq (Get-TestBytes $keyFiles['c'])) "returned $ok"
    Check 'licence key: the message LicenseKeyRetired names license.key.old' ($script:Messages -contains "LicenseKeyRetired|$oldKey") ($script:Messages -join '; ')
    $ok = Move-KgLicenseKeyAside -ConfigDir $keyConfig
    Check 'licence key: Move-KgLicenseKeyAside without a key changes nothing' (-not $ok -and (Get-TestBytes $oldKey) -eq (Get-TestBytes $keyFiles['c']))
    $script:Messages.Clear()
    $ok = Install-KgLicenseKey -Source (Join-Path $work 'no-such.key') -ConfigDir $keyConfig
    Check 'licence key: a missing source is refused (FileNotFound)' (-not $ok -and -not (Test-Path -LiteralPath $storedKey) -and ($script:Messages -contains "FileNotFound|$(Join-Path $work 'no-such.key')")) ($script:Messages -join '; ')
    # A link planted as license.key or license.key.old is refused; what it points to is not touched.
    $keyTarget = Join-Path $work 'key-link-target'
    New-Item -ItemType Directory -Path $keyTarget | Out-Null
    Set-Content -LiteralPath (Join-Path $keyTarget 'inside.txt') -Value 'x'
    & cmd.exe /c mklink /J $storedKey $keyTarget | Out-Null
    $script:Messages.Clear()
    $ok = Install-KgLicenseKey -Source $keyFiles['a'] -ConfigDir $keyConfig
    Check 'licence key: a link at license.key is refused (LinkRefused)' (-not $ok -and ($script:Messages -contains "LinkRefused|$storedKey") -and (Test-Path -LiteralPath (Join-Path $keyTarget 'inside.txt')) -and
        (Get-TestBytes $oldKey) -eq (Get-TestBytes $keyFiles['c'])) ($script:Messages -join '; ')
    $script:Messages.Clear()
    $ok = Move-KgLicenseKeyAside -ConfigDir $keyConfig
    Check 'licence key: Move-KgLicenseKeyAside refuses a link at license.key' (-not $ok -and ($script:Messages -contains "LinkRefused|$storedKey") -and (Test-Path -LiteralPath (Join-Path $keyTarget 'inside.txt'))) ($script:Messages -join '; ')
    & cmd.exe /c rmdir $storedKey
    Remove-Item -LiteralPath $oldKey -Force
    & cmd.exe /c mklink /J $oldKey $keyTarget | Out-Null
    [System.IO.File]::WriteAllText($storedKey, 'TEST-KEY-installed')
    $script:Messages.Clear()
    $ok = Install-KgLicenseKey -Source $keyFiles['a'] -ConfigDir $keyConfig
    Check 'licence key: a link at license.key.old is refused, license.key is kept' (-not $ok -and ($script:Messages -contains "LinkRefused|$oldKey") -and
        ([System.IO.File]::ReadAllText($storedKey)) -eq 'TEST-KEY-installed' -and (Test-Path -LiteralPath (Join-Path $keyTarget 'inside.txt'))) ($script:Messages -join '; ')
    & cmd.exe /c rmdir $oldKey
    Remove-Item -LiteralPath $storedKey -Force

    # The Configure parameters: -LicenseKeyFile stores, -RetireLicenseKey renames, both together are refused.
    $helperCommand = Get-Command $helper
    Check 'Configure has the parameters -LicenseKeyFile and -RetireLicenseKey' ($helperCommand.Parameters.ContainsKey('LicenseKeyFile') -and $helperCommand.Parameters.ContainsKey('RetireLicenseKey'))
    $savedKeyParams = $ConfigDir, $LicenseKeyFile, $RetireLicenseKey
    $ConfigDir = $keyConfig
    $LicenseKeyFile = $keyFiles['b']; $RetireLicenseKey = $false
    $script:Messages.Clear()
    $ok = Invoke-KgLicenseKeyStep
    Check 'Configure -LicenseKeyFile stores the key' ($ok -and (Get-TestBytes $storedKey) -eq (Get-TestBytes $keyFiles['b'])) "returned $ok"
    $LicenseKeyFile = ''; $RetireLicenseKey = $true
    $ok = Invoke-KgLicenseKeyStep
    Check 'Configure -RetireLicenseKey renames the key' ($ok -and -not (Test-Path -LiteralPath $storedKey) -and (Get-TestBytes $oldKey) -eq (Get-TestBytes $keyFiles['b'])) "returned $ok"
    $ok = Invoke-KgLicenseKeyStep
    Check 'Configure -RetireLicenseKey without an installed key succeeds' ($ok) "returned $ok"
    $LicenseKeyFile = ''; $RetireLicenseKey = $false
    $ok = Invoke-KgLicenseKeyStep
    Check 'Configure without key parameters leaves the key files alone' ($ok -and -not (Test-Path -LiteralPath $storedKey) -and (Get-TestBytes $oldKey) -eq (Get-TestBytes $keyFiles['b']))
    # A locked license.key: the rename throws, license.key.old keeps the older key (it is deleted only after the move
    # succeeded), and Configure's step logs the exception type, reports LicenseKeyFailed and returns $false instead of
    # ending Configure.
    [System.IO.File]::WriteAllText($storedKey, 'TEST-KEY-locked')
    $lock = [System.IO.File]::Open($storedKey, 'Open', 'Read', 'None')
    try {
        $message = ''
        try { [void] (Move-KgLicenseKeyFile $keyConfig) } catch { $message = $_.Exception.GetType().FullName }
        Check 'licence key: renaming a locked license.key fails and keeps license.key.old' ($message -ne '' -and (Get-TestBytes $oldKey) -eq (Get-TestBytes $keyFiles['b']) -and
            @(Get-ChildItem -LiteralPath $keyConfig -Filter '*.tmp').Count -eq 0) $message
        $LicenseKeyFile = ''; $RetireLicenseKey = $true
        $script:Messages.Clear()
        $logStart = $script:LogBuffer.Count
        $ok = Invoke-KgLicenseKeyStepSafely
        $stepLog = (@($script:LogBuffer.ToArray())[$logStart..($script:LogBuffer.Count - 1)] -join "`n")
        Check 'Configure: a failing licence key step returns $false and reports LicenseKeyFailed' (-not $ok -and ($script:Messages -match '^LicenseKeyFailed').Count -eq 1) "returned $ok; $($script:Messages -join '; ')"
        Check 'Configure: the failing licence key step logs the exception type only' ($stepLog -match 'licence key step failed \(System\.IO\.IOException\)' -and $stepLog -notmatch 'TEST-KEY' -and $stepLog -notmatch 'process cannot access') $stepLog
        Check 'Configure: after the failing step both key files are unchanged' ((Get-TestBytes $oldKey) -eq (Get-TestBytes $keyFiles['b'])) ''
    }
    finally { $lock.Dispose() }
    Remove-Item -LiteralPath $storedKey -Force
    $ConfigDir, $LicenseKeyFile, $RetireLicenseKey = $savedKeyParams
    $engineForKey = if ($PSVersionTable.PSEdition -eq 'Core') { (Get-Command pwsh).Source } else { Join-Path $PSHOME 'powershell.exe' }
    $bothMessages = Join-Path $work 'both.txt'
    & $engineForKey -NoProfile -ExecutionPolicy Bypass -File $helper -Action Configure -InstallDir (Join-Path $work 'none-app') -ConfigDir (Join-Path $work 'none-config') `
        -DataDir (Join-Path $work 'none-data') -LogDir (Join-Path $work 'none-logs') -LicenseKeyFile $keyFiles['a'] -RetireLicenseKey -MessageFile $bothMessages | Out-Null
    $bothCode = $LASTEXITCODE
    Check 'Configure with -LicenseKeyFile and -RetireLicenseKey is refused before any change' ($bothCode -eq 2 -and -not (Test-Path -LiteralPath (Join-Path $work 'none-config')) -and
        ([System.IO.File]::ReadAllText($bothMessages)) -match 'RetireLicenseKey') "exit $bothCode"

    # Message lines.
    Check 'message line format' ((Format-KgMessageLine 'ConfigInvalid' @('C:\a|b', "x`r`ny")) -eq 'ConfigInvalid|C:\a/b|x  y')
    Check 'message line without arguments' ((Format-KgMessageLine 'ConfigValid' @()) -eq 'ConfigValid')

    # Child processes get an explicit working folder, whatever the current folder of this process is. (Inno Setup's
    # Exec with an empty folder left the helper with a current folder that CreateProcess rejected with ERROR_DIRECTORY;
    # that state cannot be made here, because Windows does not let a process's current folder be deleted.)
    $cwdTest = Join-Path $work 'cwd'
    New-Item -ItemType Directory -Path $cwdTest | Out-Null
    $savedCwd = [Environment]::CurrentDirectory
    try {
        [Environment]::CurrentDirectory = $cwdTest
        $r = Invoke-KgProcess -File (Join-Path $env:SystemRoot 'System32\cmd.exe') -Arguments @('/d', '/c', 'cd') -Quiet
        Check 'a child process runs in the system folder, not in the current folder' ($r.ExitCode -eq 0 -and $r.Output -eq [Environment]::SystemDirectory) $r.Output
    }
    finally { [Environment]::CurrentDirectory = $savedCwd }
    $missing = Join-Path $work 'no-such-program.exe'
    $logged = $script:LogBuffer.Count
    $message = ''
    try { Invoke-KgProcess -File $missing -Arguments @('--secret-looking-argument') -Quiet | Out-Null } catch { $message = $_.Exception.Message }
    $newLog = ($script:LogBuffer.ToArray() | Select-Object -Skip $logged) -join "`n"
    Check 'a program that cannot be started is reported with its file name and working folder' ($message -like "*$missing*" -and $message -like "*$([Environment]::SystemDirectory)*" -and $newLog -like "*$missing*") $message
    Check 'the start failure does not show the arguments' ($message -notmatch 'secret-looking' -and $newLog -notmatch 'secret-looking')

    # Actions that need no elevation when no KeysGateway service is installed.
    $engine = if ($PSVersionTable.PSEdition -eq 'Core') { (Get-Command pwsh).Source } else { Join-Path $PSHOME 'powershell.exe' }
    if (-not (Get-Service -Name 'KeysGateway' -ErrorAction SilentlyContinue)) {
        $logDir = Join-Path $work 'logs'
        & $engine -NoProfile -ExecutionPolicy Bypass -File $helper -Action Stop -LogDir $logDir -MessageFile (Join-Path $work 'm0.txt') | Out-Null
        Check 'a missing log folder is not created (no folder with an inherited ACL)' (-not (Test-Path -LiteralPath $logDir))
        New-Item -ItemType Directory -Path $logDir | Out-Null
        Set-TestOwner $logDir $me
        Check 'fixture: the log folder is owned by the current user' ((Get-TestOwner $logDir) -eq $me) (Get-TestOwner $logDir)
        $messages = Join-Path $work 'messages.txt'
        $argsFile = Join-Path $work 'init-args.txt'
        Set-Content -LiteralPath $argsFile -Value '--backend'
        & $engine -NoProfile -ExecutionPolicy Bypass -File $helper -Action Stop -LogDir $logDir -MessageFile $messages -InitArgsFile $argsFile | Out-Null
        $code = $LASTEXITCODE
        $bytes = [System.IO.File]::ReadAllBytes($messages)
        Check 'Stop without a service: exit 0, ServiceNotInstalled' ($code -eq 0 -and ([System.IO.File]::ReadAllText($messages)).Trim() -eq 'ServiceNotInstalled')
        Check 'the message file is UTF-8 with a BOM' ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
        # The folder is owned by the current user, not an administrator: setup.log must not be written there.
        Check 'setup.log is not written into a log folder owned by a non-administrator' (-not (Test-Path -LiteralPath (Join-Path $logDir 'setup.log')))
        Check 'the init arguments file is deleted' (-not (Test-Path -LiteralPath $argsFile))
        # A message file planted under the expected name is neither overwritten nor used.
        $plantedMessage = Join-Path $work 'planted.txt'
        Set-Content -LiteralPath $plantedMessage -Value 'planted'
        & $engine -NoProfile -ExecutionPolicy Bypass -File $helper -Action Stop -LogDir $logDir -MessageFile $plantedMessage | Out-Null
        Check 'a planted message file is not overwritten' (([System.IO.File]::ReadAllText($plantedMessage)).Trim() -eq 'planted')
    }
    else {
        Write-Host '  skip Stop action test: a KeysGateway service is installed'
    }
    $purgeRoot = Join-Path $work 'purge'
    foreach ($d in 'config\secrets', 'logs', 'data') { New-Item -ItemType Directory -Path (Join-Path $purgeRoot $d) -Force | Out-Null }
    Set-Content -LiteralPath (Join-Path $purgeRoot 'data\meta.db') -Value 'x'
    & $engine -NoProfile -ExecutionPolicy Bypass -File $helper -Action Purge -ConfigDir (Join-Path $purgeRoot 'config') -LogDir (Join-Path $purgeRoot 'logs') `
        -DataDir (Join-Path $purgeRoot 'data') -MessageFile (Join-Path $work 'purge.txt') | Out-Null
    Check 'Purge deletes config and logs and keeps data' ($LASTEXITCODE -eq 0 -and -not (Test-Path -LiteralPath (Join-Path $purgeRoot 'config')) -and
        -not (Test-Path -LiteralPath (Join-Path $purgeRoot 'logs')) -and (Test-Path -LiteralPath (Join-Path $purgeRoot 'data\meta.db')))
    New-Item -ItemType Directory -Path (Join-Path $purgeRoot 'config\data') -Force | Out-Null
    & $engine -NoProfile -ExecutionPolicy Bypass -File $helper -Action Purge -ConfigDir (Join-Path $purgeRoot 'config') -DataDir (Join-Path $purgeRoot 'config\data') `
        -MessageFile (Join-Path $work 'purge2.txt') | Out-Null
    Check 'Purge keeps a folder that contains the data folder' (Test-Path -LiteralPath (Join-Path $purgeRoot 'config\data'))
    $purge3 = Join-Path $work 'purge3'
    New-Item -ItemType Directory -Path (Join-Path $purge3 'config') -Force | Out-Null
    & cmd.exe /c mklink /J (Join-Path $purge3 'config\link') $target | Out-Null
    & $engine -NoProfile -ExecutionPolicy Bypass -File $helper -Action Purge -ConfigDir (Join-Path $purge3 'config') -DataDir (Join-Path $purge3 'data') `
        -MessageFile (Join-Path $work 'purge3.txt') | Out-Null
    Check 'Purge refuses a folder that contains a link; the link target is untouched' ((Test-Path -LiteralPath (Join-Path $purge3 'config')) -and
        (Test-Path -LiteralPath (Join-Path $target 'inside.txt')) -and ([System.IO.File]::ReadAllText((Join-Path $work 'purge3.txt')) -match 'PurgeRefused'))
    & cmd.exe /c rmdir (Join-Path $purge3 'config\link')
    & cmd.exe /c rmdir (Join-Path $planted 'junction')
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:failures.Count -gt 0) {
    Write-Host "kg-setup.ps1 unit tests FAILED: $($script:failures -join '; ')"
    exit 1
}
Write-Host 'kg-setup.ps1 unit tests passed.'
exit 0
