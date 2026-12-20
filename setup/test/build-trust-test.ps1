#Requires -Version 7.3
<#
.SYNOPSIS
    Tests the checks of a build that signs (setup/Common/KgBuild.psm1 and setup/build.ps1); builds and signs nothing.
.DESCRIPTION
    - Programs: Resolve-KgTool finds a program on PATH by its full path, and refuses one in a folder that Everyone can
      write to with -Trusted and in a signing build (KEYSGATEWAY_SIGNING_BUILD=1); the Linux signing command
      (KEYSGATEWAY_SIGN_LINUX_CMD) is refused the same way. A PATH folder that Everyone can write to, a missing PATH
      folder that any account could create and a relative PATH entry are refused. Which rights count (Get-KgBroadWriteAccess),
      with synthetic entries for Users on locked folders in the user's profile; programs behind junctions; the folders
      below dotnet and below the root of a Git for Windows or MSYS2 installation (a program in it loads libraries from
      sibling folders); the cache of the tool trees found safe, which survives the module's re-import within a build
      and not a change of the tree's root; the folders above the checkout (also a .globalconfig) and the check before
      signing; every file and folder in the checkout and the artifacts folder (a file with an access entry for others,
      a folder that passes such an entry on, an item of another owner); the Docker configuration and CLI plug-in
      folders.
      Windows only (the folder rights are set with icacls on temporary folders that are deleted afterwards).
    - build.ps1 refuses KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING together with -RequireSigning, and -VersionOverride in a
      build that signs, before it does anything. The manifest's SDK is resolved in the repository root.
    - MSBuild (a small project, any platform): a Directory.Build.targets and .rsp above the project are used, unless
      -noAutoResponse is given (.rsp) or the project's folder has the repository's empty root files.
    - The checkout checks, on a temporary repository with a local bare repository as origin: a clean checkout at its
      published annotated tag passes; bin and obj folders under src/ and tests/ are deleted; an ignored file under
      src/ (a *.props in an ignored Debug folder, a *.csproj.user) or an ignored *.user at the root is refused; a tag
      that is missing on origin, that points at another commit there, or an origin that cannot be reached is refused;
      a file marked skip-worktree or assume-unchanged is refused;
      a bin folder with tracked files is not deleted.
    The temporary repositories use an empty git configuration (GIT_CONFIG_GLOBAL, GIT_CONFIG_NOSYSTEM), so that the
    user's settings take no part.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot '..' 'Common' 'KgBuild.psm1') -Force
$buildScript = Join-Path $PSScriptRoot '..' 'build.ps1'

$script:failures = [System.Collections.Generic.List[string]]::new()
function Check([string] $Name, [bool] $Condition, [string] $Detail = '') {
    if ($Condition) { Write-Host "  ok   $Name" } else { Write-Host "  FAIL $Name $Detail"; $script:failures.Add($Name) }
}
function Get-Failure([scriptblock] $Block) {
    try { & $Block | Out-Null; return '' } catch { return $_.Exception.Message }
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('kg-trust-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$saved = @{}
$script:lockedRoot = $null
foreach ($name in 'PATH', 'KEYSGATEWAY_SIGNING_BUILD', 'KEYSGATEWAY_SIGN_LINUX_CMD', 'KEYSGATEWAY_SIGN_PE_CMD', 'KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING',
    'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_NOSYSTEM') {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name)
}
try {
    Remove-Item Env:KEYSGATEWAY_SIGNING_BUILD -ErrorAction SilentlyContinue

    # --- Programs and PATH.
    $git = Resolve-KgTool -Name 'git'
    Check 'a program on PATH is resolved to its full path' ([System.IO.Path]::IsPathRooted($git) -and (Test-Path -LiteralPath $git -PathType Leaf))
    Check 'a missing program is an error' ((Get-Failure { Resolve-KgTool -Name 'kg-no-such-program' }) -match 'not found')
    Check 'a missing program with -Optional is $null' ($null -eq (Resolve-KgTool -Name 'kg-no-such-program' -Optional))

    if ($IsWindows) {
        $open = Join-Path $work 'open'
        New-Item -ItemType Directory -Path $open | Out-Null
        & icacls $open /grant '*S-1-1-0:(OI)(CI)M' /Q | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "icacls failed on $open." }
        $tool = Join-Path $open 'kgfaketool.cmd'
        Set-Content -LiteralPath $tool -Encoding ascii -Value '@exit /b 0'
        $env:PATH = "$open;$($saved['PATH'])"

        Check 'outside a signing build, a program in an open folder is resolved' ((Resolve-KgTool -Name 'kgfaketool') -eq $tool)
        $message = Get-Failure { Resolve-KgTool -Name 'kgfaketool' -Trusted }
        Check 'with -Trusted, a program in a folder Everyone can write to is refused' ($message -match 'Everyone' -and $message -match 'other local accounts') $message
        $env:KEYSGATEWAY_SIGNING_BUILD = '1'
        $message = Get-Failure { Resolve-KgTool -Name 'kgfaketool' }
        Check 'in a signing build, a program in a folder Everyone can write to is refused' ($message -match 'Everyone') $message
        $message = Get-Failure { Resolve-KgTool -Name $tool }
        Check 'in a signing build, a full path in such a folder is refused too' ($message -match 'Everyone') $message
        Remove-Item Env:KEYSGATEWAY_SIGNING_BUILD
        $env:PATH = $saved['PATH']

        $env:KEYSGATEWAY_SIGN_LINUX_CMD = $tool
        $message = Get-Failure { Get-KgLinuxSigningCommand }
        Check 'a Linux signing command that Everyone can change is refused' ($message -match 'KEYSGATEWAY_SIGN_LINUX_CMD' -and $message -match 'Everyone') $message
        $env:KEYSGATEWAY_SIGN_LINUX_CMD = $saved['KEYSGATEWAY_SIGN_LINUX_CMD']

        $system = [Environment]::SystemDirectory
        $missing = Join-Path ([System.IO.Path]::GetPathRoot($system)) ('kg-missing-' + [guid]::NewGuid().ToString('N')) 'bin'
        $unsafe = @(Get-KgUnsafePathFolders -PathValue "$system;$open;$missing;.\bin;$system")
        Check 'a PATH folder Everyone can write to is refused' (@($unsafe | Where-Object Folder -eq $open).Count -eq 1)
        Check 'a missing PATH folder that any account can create is refused' (@($unsafe | Where-Object Folder -eq $missing).Count -eq 1)
        Check 'a relative PATH entry is refused' (@($unsafe | Where-Object Folder -eq '.\bin').Count -eq 1)
        Check 'the system folder passes' ($unsafe.Count -eq 3)
        $message = Get-Failure { Assert-KgSafePath -PathValue "$system;$open" }
        Check 'the PATH refusal names the folder and a PATH without it' ($message -match [regex]::Escape($open) -and $message -match "PATH = '$([regex]::Escape($system))'") $message

        # --- Which rights count (synthetic access entries on locked temporary folders). Users (S-1-5-32-545) stands
        # for another account. Each case gets a new tree: <locked>\anc\prog\tool.cmd. The trees are in the user's
        # profile, whose folders other accounts cannot change (the temporary folder may be elsewhere and open).
        $locked = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) ('kg-trust-test-' + [guid]::NewGuid().ToString('N'))
        $script:lockedRoot = $locked
        New-Item -ItemType Directory -Path $locked | Out-Null
        # The checks report the final path (links resolved; a packaged app may also see its profile redirected).
        $locked = Get-KgFinalPath $locked
        $script:lockedRoot = $locked
        $users = '*S-1-5-32-545'
        $self = "*$([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)"
        function New-LockedFolder([string] $Path) {
            New-Item -ItemType Directory -Path $Path | Out-Null
            & icacls $Path /inheritance:r /grant:r "${self}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls failed on $Path." }
        }
        function Grant([string] $Path, [string] $Entry) {
            & icacls $Path /grant "${users}:$Entry" /Q | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls /grant $Entry failed on $Path." }
        }
        $script:treeCount = 0
        function New-Tree {
            $script:treeCount++
            $base = Join-Path $locked "acl$script:treeCount"
            New-LockedFolder $base
            $prog = Join-Path $base 'anc' 'prog'
            New-Item -ItemType Directory -Path $prog | Out-Null
            $file = Join-Path $prog 'tool.cmd'
            Set-Content -LiteralPath $file -Encoding ascii -Value '@exit /b 0'
            return [pscustomobject]@{ Anc = (Join-Path $base 'anc'); Prog = $prog; File = $file }
        }
        $t = New-Tree
        $found = @(Get-KgBroadWriteAccess -Path $t.File)
        Check 'rights: a program in a locked folder passes' ($found.Count -eq 0) ($found -join '; ')
        $t = New-Tree; Grant $t.Anc '(AD)'
        $found = @(Get-KgBroadWriteAccess -Path $t.File)
        Check 'rights: create folders on a folder above the program''s folder is not reported' ($found.Count -eq 0) ($found -join '; ')
        $t = New-Tree; Grant $t.Anc '(CI)(AD)'
        $found = @(Get-KgBroadWriteAccess -Path $t.File)
        Check 'rights: create folders inherited by the program''s folder is reported (a <program>.local folder redirects its libraries)' (
            @($found | Where-Object { $_ -match 'Users' -and $_ -match "$([regex]::Escape($t.Prog))$" }).Count -eq 1) ($found -join '; ')
        $t = New-Tree; Grant $t.Anc '(WD)'
        $found = @(Get-KgBroadWriteAccess -Path $t.File)
        Check 'rights: create files on a folder above the program''s folder is not reported' ($found.Count -eq 0) ($found -join '; ')
        $t = New-Tree; Grant $t.Prog '(WD)'
        $found = @(Get-KgBroadWriteAccess -Path $t.File)
        Check 'rights: create files in the program''s own folder is reported' (@($found | Where-Object { $_ -match 'Users' -and $_ -match [regex]::Escape($t.Prog) }).Count -eq 1) ($found -join '; ')
        $t = New-Tree; Grant $t.Anc '(DC)'
        $found = @(Get-KgBroadWriteAccess -Path $t.File)
        Check 'rights: delete children on an ancestor is reported' (@($found | Where-Object { $_ -match [regex]::Escape($t.Anc) }).Count -eq 1) ($found -join '; ')
        $t = New-Tree; Grant $t.Anc '(D)'
        $found = @(Get-KgBroadWriteAccess -Path $t.File)
        Check 'rights: delete (rename) on an ancestor is reported' (@($found | Where-Object { $_ -match [regex]::Escape($t.Anc) }).Count -eq 1) ($found -join '; ')
        $t = New-Tree; Grant $t.Anc '(WDAC)'
        $found = @(Get-KgBroadWriteAccess -Path $t.File)
        Check 'rights: change permissions on an ancestor is reported' ($found.Count -eq 1) ($found -join '; ')
        $t = New-Tree; Grant $t.File '(WD)'
        $found = @(Get-KgBroadWriteAccess -Path $t.File)
        Check 'rights: write data on the program is reported' (@($found | Where-Object { $_ -match [regex]::Escape($t.File) }).Count -eq 1) ($found -join '; ')
        $t = New-Tree; Grant $t.File '(AD)'
        $found = @(Get-KgBroadWriteAccess -Path $t.File)
        Check 'rights: append data on the program is reported' ($found.Count -eq 1) ($found -join '; ')
        $t = New-Tree; Grant $t.File '(WA,WEA)'
        $found = @(Get-KgBroadWriteAccess -Path $t.File)
        Check 'rights: write attributes on the program is not reported' ($found.Count -eq 0) ($found -join '; ')
        $t = New-Tree; Grant $t.Prog '(AD)'
        $found = @(Get-KgBroadWriteAccess -Path $t.Prog)
        Check 'rights: create folders in a searched folder itself is reported' ($found.Count -eq 1) ($found -join '; ')
        $t = New-Tree; Grant $t.Anc '(CI)(AD)'
        $reasons = @(Get-KgUnsafeFolderReasons -Folder (Join-Path $t.Anc 'missing'))
        Check 'rights: a missing folder whose parent lets others create folders is reported' ($reasons.Count -gt 0 -and $reasons[0] -match 'does not exist') ($reasons -join '; ')
        $t = New-Tree
        $reasons = @(Get-KgUnsafeFolderReasons -Folder (Join-Path $t.Anc 'missing'))
        Check 'rights: a missing folder under a locked parent passes' ($reasons.Count -eq 0) ($reasons -join '; ')

        # --- Links: the path as given and the final path are both checked.
        $linkBase = Join-Path $locked 'links'
        New-LockedFolder $linkBase
        $openTree = Join-Path $linkBase 'open-tree'
        New-Item -ItemType Directory -Path (Join-Path $openTree 'bin') | Out-Null
        Grant $openTree '(OI)(CI)M'
        Set-Content -LiteralPath (Join-Path $openTree 'bin' 'tool.cmd') -Encoding ascii -Value '@exit /b 0'
        $lockedTree = Join-Path $linkBase 'locked-tree'
        New-Item -ItemType Directory -Path (Join-Path $lockedTree 'bin') | Out-Null
        Set-Content -LiteralPath (Join-Path $lockedTree 'bin' 'tool.cmd') -Encoding ascii -Value '@exit /b 0'
        $toolsFolder = Join-Path $linkBase 'tools'
        New-Item -ItemType Directory -Path $toolsFolder | Out-Null
        New-Item -ItemType Junction -Path (Join-Path $toolsFolder 'open') -Target $openTree | Out-Null
        New-Item -ItemType Junction -Path (Join-Path $toolsFolder 'locked') -Target $lockedTree | Out-Null
        $viaJunction = Join-Path $toolsFolder 'open' 'bin' 'tool.cmd'
        $found = @(Get-KgBroadWriteAccess -Path $viaJunction)
        Check 'links: a program behind a junction into a tree others can write to is reported' (
            @($found | Where-Object { $_ -match 'Users' -and $_ -match [regex]::Escape($openTree) }).Count -gt 0) ($found -join '; ')
        $message = Get-Failure { Resolve-KgTool -Name $viaJunction -Trusted }
        Check 'links: such a program is refused' ($message -match 'other local accounts' -and $message -match [regex]::Escape($openTree)) $message
        $found = @(Get-KgBroadWriteAccess -Path (Join-Path $toolsFolder 'locked' 'bin' 'tool.cmd'))
        Check 'links: a program behind a junction into a locked tree passes' ($found.Count -eq 0) ($found -join '; ')
        Grant $toolsFolder '(DC)'
        $found = @(Get-KgBroadWriteAccess -Path (Join-Path $toolsFolder 'locked' 'bin' 'tool.cmd'))
        Check 'links: a junction that others can replace (delete children on its folder) is reported' (
            @($found | Where-Object { $_ -match [regex]::Escape($toolsFolder) }).Count -gt 0) ($found -join '; ')

        # --- Tools that load files from their subfolders (dotnet): every folder below is checked.
        $dotnetRoot = Join-Path $locked 'dotnet'
        New-LockedFolder $dotnetRoot
        $fxr = Join-Path $dotnetRoot 'host' 'fxr' '10.0.0'
        New-Item -ItemType Directory -Path $fxr, (Join-Path $dotnetRoot 'sdk' '10.0.100') | Out-Null
        $dotnetExe = Join-Path $dotnetRoot 'dotnet.exe'
        Set-Content -LiteralPath $dotnetExe -Value 'not a program'
        $found = @(Get-KgTreeWriteAccess -Folder $dotnetRoot)
        Check 'tool tree: a locked dotnet folder passes' ($found.Count -eq 0) ($found -join '; ')
        Check 'tool tree: dotnet in a locked folder passes' ((Get-Failure { Assert-KgTrustedTool -Path $dotnetExe -What 'dotnet' }) -eq '')
        Grant (Join-Path $dotnetRoot 'host' 'fxr') '(OI)(CI)(WD,AD)'
        $found = @(Get-KgTreeWriteAccess -Folder $dotnetRoot)
        Check 'tool tree: a subfolder others can write to (host\fxr) is reported' (
            @($found | Where-Object { $_ -match 'Users' -and $_ -match [regex]::Escape((Join-Path $dotnetRoot 'host' 'fxr')) }).Count -gt 0) ($found -join '; ')
        $dotnetRoot2 = Join-Path $locked 'dotnet2'
        New-LockedFolder $dotnetRoot2
        New-Item -ItemType Directory -Path (Join-Path $dotnetRoot2 'shared') | Out-Null
        New-Item -ItemType Junction -Path (Join-Path $dotnetRoot2 'shared' 'Microsoft.NETCore.App') -Target $openTree | Out-Null
        $dotnetExe2 = Join-Path $dotnetRoot2 'dotnet.exe'
        Set-Content -LiteralPath $dotnetExe2 -Value 'not a program'
        $message = Get-Failure { Assert-KgTrustedTool -Path $dotnetExe2 -What 'dotnet' }
        Check 'tool tree: dotnet with a junction below it into a tree others can write to is refused' ($message -match [regex]::Escape($openTree)) $message

        # --- Programs that load libraries from sibling folders: Git for Windows (cmd\git.exe runs mingw64\bin\git.exe,
        # which loads mingw64\bin and usr\bin) and MSYS2 (usr\bin\bsdtar.exe; the runtime reads <root>\etc). The whole
        # installation is checked.
        $gitRoot = Join-Path $locked 'Git'
        New-LockedFolder $gitRoot
        New-Item -ItemType Directory -Path (Join-Path $gitRoot 'cmd'), (Join-Path $gitRoot 'mingw64' 'bin'), (Join-Path $gitRoot 'usr' 'bin'), (Join-Path $gitRoot 'etc') | Out-Null
        $gitCmd = Join-Path $gitRoot 'cmd' 'git.exe'
        Set-Content -LiteralPath $gitCmd -Value 'not a program'
        Check 'sibling folders: the root of a Git installation is found for cmd\git.exe' ((Get-KgToolTreeRoot -Path $gitCmd) -eq $gitRoot)
        Check 'sibling folders: and for mingw64\bin\git.exe' ((Get-KgToolTreeRoot -Path (Join-Path $gitRoot 'mingw64' 'bin' 'git.exe')) -eq $gitRoot)
        Check 'sibling folders: a program in the system folder has no tree' ($null -eq (Get-KgToolTreeRoot -Path (Join-Path ([Environment]::SystemDirectory) 'tar.exe')))
        # (Refused first: a tree found safe is not walked again while its root is unchanged, see the cache below.)
        Grant (Join-Path $gitRoot 'mingw64' 'bin') '(OI)(CI)(WD,AD)'
        $message = Get-Failure { Assert-KgTrustedTool -Path $gitCmd -What 'git' }
        Check 'sibling folders: cmd\git.exe is refused when others can write to mingw64\bin' ($message -match 'Users' -and
            $message -match [regex]::Escape((Join-Path $gitRoot 'mingw64' 'bin'))) $message
        & icacls (Join-Path $gitRoot 'mingw64' 'bin') /remove:g $users /Q | Out-Null
        $message = Get-Failure { Assert-KgTrustedTool -Path $gitCmd -What 'git' }
        Check 'sibling folders: a locked Git installation passes' ($message -eq '') $message
        $msysRoot = Join-Path $locked 'msys64'
        New-LockedFolder $msysRoot
        New-Item -ItemType Directory -Path (Join-Path $msysRoot 'usr' 'bin'), (Join-Path $msysRoot 'etc') | Out-Null
        Set-Content -LiteralPath (Join-Path $msysRoot 'usr' 'bin' 'msys-2.0.dll') -Value 'not a library'
        $bsdtar = Join-Path $msysRoot 'usr' 'bin' 'bsdtar.exe'
        Set-Content -LiteralPath $bsdtar -Value 'not a program'
        Check 'sibling folders: the root of an MSYS2 installation is found for usr\bin\bsdtar.exe' ((Get-KgToolTreeRoot -Path $bsdtar) -eq $msysRoot)
        Grant (Join-Path $msysRoot 'etc') '(OI)(CI)M'
        $message = Get-Failure { Assert-KgTrustedTool -Path $bsdtar -What 'bsdtar' }
        Check 'sibling folders: MSYS2''s bsdtar is refused when others can change its etc folder' ($message -match [regex]::Escape((Join-Path $msysRoot 'etc'))) $message

        # --- The cache of the tool trees found safe: kept across the module's re-import with -Force (as sign.ps1 and the
        # packagers do) within a build, dropped at its end, and not used once the tree's root has changed.
        $cachedRoot = Join-Path $locked 'dotnet-cached'
        New-LockedFolder $cachedRoot
        New-Item -ItemType Directory -Path (Join-Path $cachedRoot 'host' 'fxr') | Out-Null
        $cachedExe = Join-Path $cachedRoot 'dotnet.exe'
        Set-Content -LiteralPath $cachedExe -Value 'not a program'
        $cachedFinal = Get-KgFinalPath $cachedRoot
        Start-KgToolTreeCache
        try {
            Check 'tool tree cache: a locked dotnet passes' ((Get-Failure { Assert-KgTrustedTool -Path $cachedExe -What 'dotnet' }) -eq '')
            Check 'tool tree cache: the tree is recorded' ((Get-KgToolTreeCache).ContainsKey($cachedFinal))
            Import-Module (Join-Path $PSScriptRoot '..' 'Common' 'KgBuild.psm1') -Force
            Check 'tool tree cache: it survives the module''s re-import with -Force' ((Get-KgToolTreeCache).ContainsKey($cachedFinal))
            # A folder added to the tree changes its root: the cached result is not used.
            $added = Join-Path $cachedRoot 'added'
            New-Item -ItemType Directory -Path $added | Out-Null
            Grant $added '(OI)(CI)M'
            $message = Get-Failure { Assert-KgTrustedTool -Path $cachedExe -What 'dotnet' }
            Check 'tool tree cache: a folder added to the tree afterwards is found' ($message -match [regex]::Escape($added)) $message
            Check 'tool tree cache: a refused tree is not recorded' (-not (Get-KgToolTreeCache).ContainsKey($cachedFinal))
        }
        finally { Stop-KgToolTreeCache }
        Check 'tool tree cache: the end of the build drops it' (-not (Get-KgToolTreeCache).ContainsKey($cachedFinal))

        # --- The checkout and the artifacts folder of a signing build.
        $checkout = Join-Path $locked 'checkout'
        New-LockedFolder $checkout
        $artifacts = Join-Path $checkout 'artifacts'
        $message = Get-Failure { Assert-KgSafeBuildFolders -Folders @($checkout, $artifacts) }
        Check 'build folders: a locked checkout with a missing artifacts folder passes' ($message -eq '') $message
        New-Item -ItemType Directory -Path $artifacts | Out-Null
        Grant $artifacts '(OI)(CI)M'
        $message = Get-Failure { Assert-KgSafeBuildFolders -Folders @($checkout, $artifacts) }
        Check 'build folders: an artifacts folder that other accounts can write to is refused' ($message -match [regex]::Escape($artifacts) -and
            $message -match 'Users' -and $message -notmatch [regex]::Escape("${checkout}:")) $message
        Grant $checkout '(CI)(WD)'
        $message = Get-Failure { Assert-KgSafeBuildFolders -Folders @($checkout) }
        Check 'build folders: a checkout in which other accounts can create files is refused' ($message -match [regex]::Escape($checkout) -and $message -match 'Protect the signing machine') $message
        # MSBuild and NuGet read files from every folder above the checkout: there, create files counts too.
        $openParent = Join-Path $locked 'open-parent'
        New-LockedFolder $openParent
        Grant $openParent '(CI)(WD)'
        $lockedCheckout = Join-Path $openParent 'checkout'
        New-LockedFolder $lockedCheckout
        $message = Get-Failure { Assert-KgSafeBuildFolders -Folders @($lockedCheckout) }
        Check 'build folders: a locked checkout under a parent in which other accounts can create files is refused' (
            $message -match [regex]::Escape("${lockedCheckout}:") -and $message -match "Users: [^;]*on $([regex]::Escape($openParent))(;|`$|`r?`n)") $message
        $found = @(Get-KgBroadWriteAccess -Path $lockedCheckout)
        Check 'build folders: the same parent is not reported for a program''s folder (it reads nothing from there)' ($found.Count -eq 0) ($found -join '; ')
        $foldersParent = Join-Path $locked 'folders-parent'
        New-LockedFolder $foldersParent
        Grant $foldersParent '(AD)'
        $lockedCheckout2 = Join-Path $foldersParent 'checkout'
        New-LockedFolder $lockedCheckout2
        $message = Get-Failure { Assert-KgSafeBuildFolders -Folders @($lockedCheckout2) }
        Check 'build folders: create folders (no files) on a parent of a locked checkout passes' ($message -eq '') $message

        # A file planted above the checkout after the start-up check is found by the check before signing.
        $plantParent = Join-Path $locked 'plant-parent'
        New-LockedFolder $plantParent
        $plantCheckout = Join-Path $plantParent 'checkout'
        New-LockedFolder $plantCheckout
        $plantArtifacts = Join-Path $plantCheckout 'artifacts'
        $message = Get-Failure { Assert-KgSigningInputs -Folders @($plantCheckout, $plantArtifacts) -RepoRoot $plantCheckout }
        Check 'signing inputs: a locked checkout without build files above it passes' ($message -eq '') $message
        foreach ($name in 'Directory.Build.targets', 'NuGet.Config', '.globalconfig') {
            $planted = Join-Path $plantParent $name
            Set-Content -LiteralPath $planted -Value '<Project />'
            $message = Get-Failure { Assert-KgSigningInputs -Folders @($plantCheckout, $plantArtifacts) -RepoRoot $plantCheckout }
            Check "signing inputs: a $name planted above the checkout is refused" ($message -match [regex]::Escape($planted)) $message
            Remove-Item -LiteralPath $planted
        }
        # Everything in the checkout and the artifacts folder: an item that another account owns, or that has an access
        # entry for one, could be changed after the folders were locked (it keeps its owner and explicit entries).
        $treeCheckout = Join-Path $locked 'tree-checkout'
        New-LockedFolder $treeCheckout
        $treeArtifacts = Join-Path $treeCheckout 'artifacts'
        New-Item -ItemType Directory -Path (Join-Path $treeCheckout '.git' 'hooks'), (Join-Path $treeArtifacts 'stage' 'win-x64') -Force | Out-Null
        $gitConfig = Join-Path $treeCheckout '.git' 'config'
        $stagedDll = Join-Path $treeArtifacts 'stage' 'win-x64' 'KeysGateway.Server.dll'
        Set-Content -LiteralPath $gitConfig -Value '[core]'
        Set-Content -LiteralPath $stagedDll -Value 'not a library'
        $treeCheck = { Assert-KgSigningInputs -Folders @($treeCheckout, $treeArtifacts) -TreeFolders @($treeCheckout, $treeArtifacts) -RepoRoot $treeCheckout }
        $message = Get-Failure $treeCheck
        Check 'build trees: a locked checkout whose items are all the build account''s passes' ($message -eq '') $message
        Grant $gitConfig '(W)'
        $message = Get-Failure $treeCheck
        Check 'build trees: a .git\config with an access entry that lets others write to it is refused' ($message -match [regex]::Escape($gitConfig) -and
            $message -match 'Users' -and $message -match 'the files and folders in it') $message
        Check 'build trees: the artifacts folder inside the checkout is walked once' (@($message -split "`n" | Where-Object { $_ -match 'the files and folders in it' }).Count -eq 1) $message
        & icacls $gitConfig /remove:g $users /Q | Out-Null
        Check 'build trees: with the entry removed it passes again' ((Get-Failure $treeCheck) -eq '')
        Grant (Join-Path $treeArtifacts 'stage') '(OI)(CI)M'
        $message = Get-Failure { Assert-KgSafeBuildFolders -Folders @($treeArtifacts) -TreeFolders @($treeArtifacts) }
        Check 'build trees: a staged file that inherits write access for others from artifacts\stage is refused' ($message -match 'Users' -and
            $message -match [regex]::Escape((Join-Path $treeArtifacts 'stage'))) $message
        & icacls (Join-Path $treeArtifacts 'stage') /remove:g $users /T /Q | Out-Null
        Check 'build trees: with the entries removed it passes again' ((Get-Failure $treeCheck) -eq '')
        # Another owner. The checks name an owner outside SYSTEM, Administrators, TrustedInstaller and the build account
        # (checked on a security descriptor here; a real item of another owner needs an elevated test, below).
        $foreign = [System.Security.AccessControl.FileSecurity]::new()
        $foreign.SetSecurityDescriptorSddlForm("O:BUD:(A;;FA;;;SY)(A;;FA;;;BA)")
        $problems = & (Get-Module KgBuild) { param($Security) @(Get-KgSecurityProblems -Security $Security -Mask 0x2 -Trusted (Get-KgTrustedSids) -Where 'X') } $foreign
        Check 'build trees: an item owned by another account is reported with its owner' (@($problems | Where-Object { $_ -match '^owner BUILTIN\\Users of X$' }).Count -eq 1) ($problems -join '; ')
        $elevated = ([System.Security.Principal.WindowsPrincipal] [System.Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        if ($elevated) {
            $hook = Join-Path $treeCheckout '.git' 'hooks' 'pre-commit'
            Set-Content -LiteralPath $hook -Value '#!/bin/sh'
            & icacls $hook /setowner $users /Q | Out-Null
            $message = Get-Failure $treeCheck
            Check 'build trees: a file owned by another account (.git\hooks\pre-commit) is refused' ($message -match "owner BUILTIN\\Users of $([regex]::Escape($hook))") $message
            Remove-Item -LiteralPath $hook -Force
        }
        else { Write-Host '  skip a real item of another owner (needs an elevated console)' }

        Check 'build.ps1 checks the signing inputs again before each signing step' (
            @(Select-String -LiteralPath $buildScript -Pattern '& \$recheck ').Count -eq 4 -and
            @(Select-String -LiteralPath $buildScript -Pattern 'Assert-KgSigningInputs -Folders \$buildFolders -TreeFolders \$treeFolders').Count -eq 2)

        # --- Docker CLI plug-in folders (synthetic locations): <config>\cli-plugins, <ProgramData>\Docker\cli-plugins,
        # <ProgramFiles>\Docker\cli-plugins and the folders of cliPluginsExtraDirs in <config>\config.json.
        $dockerBase = Join-Path $locked 'docker'
        New-LockedFolder $dockerBase
        $config = Join-Path $dockerBase 'config'
        $programData = Join-Path $dockerBase 'ProgramData'
        $programFiles = Join-Path $dockerBase 'ProgramFiles'
        New-Item -ItemType Directory -Path $config, $programData, $programFiles | Out-Null
        $extra = Join-Path $dockerBase 'extra-plugins'
        [System.IO.File]::WriteAllText((Join-Path $config 'config.json'), (@{ cliPluginsExtraDirs = @($extra) } | ConvertTo-Json))
        $pluginFolders = @(Get-KgDockerPluginFolders -ConfigFolder $config -ProgramData $programData -ProgramFiles $programFiles)
        Check 'docker: the plug-in folders are the extra folders, the config folder''s, ProgramData''s and Program Files''' (
            ($pluginFolders -join '|') -eq (@($extra, (Join-Path $config 'cli-plugins'), (Join-Path $programData 'Docker' 'cli-plugins'),
                    (Join-Path $programFiles 'Docker' 'cli-plugins')) -join '|')) ($pluginFolders -join '; ')
        $message = Get-Failure { Assert-KgSafeDockerPlugins -ConfigFolder $config -Folders $pluginFolders }
        Check 'docker: missing plug-in folders under locked folders pass' ($message -eq '') $message
        New-Item -ItemType Directory -Path (Join-Path $programFiles 'Docker' 'cli-plugins') | Out-Null
        $message = Get-Failure { Assert-KgSafeDockerPlugins -ConfigFolder $config -Folders $pluginFolders }
        Check 'docker: an existing locked plug-in folder passes' ($message -eq '') $message
        # Like C:\ProgramData: other accounts may create folders in it, so they could create Docker\cli-plugins.
        Grant $programData '(CI)(AD)'
        $message = Get-Failure { Assert-KgSafeDockerPlugins -ConfigFolder $config -Folders $pluginFolders }
        Check 'docker: a missing plug-in folder that other accounts can create is refused' ($message -match 'docker-buildx' -and
            $message -match [regex]::Escape((Join-Path $programData 'Docker' 'cli-plugins')) -and $message -match 'does not exist') $message
        Check 'docker: the refusal says how to create and lock the missing folder' ($message -match 'SetSecurityDescriptorSddlForm\(''O:BAD:P\(' -and $message -match 'FileSystemAclExtensions\]::Create') $message
        $writable = Join-Path $config 'cli-plugins'
        New-Item -ItemType Directory -Path $writable | Out-Null
        Grant $writable '(OI)(CI)M'
        $message = Get-Failure { Assert-KgSafeDockerPlugins -ConfigFolder $config -Folders @($writable) }
        Check 'docker: a plug-in folder that other accounts can write to is refused' ($message -match [regex]::Escape($writable) -and $message -match 'Users') $message
        # The configuration itself: whoever can change config.json can add a plug-in folder or a credential helper.
        $configJson = Join-Path $config 'config.json'
        Grant $configJson '(WD)'
        $message = Get-Failure { Assert-KgSafeDockerPlugins -ConfigFolder $config -Folders @() }
        Check 'docker: a config.json that other accounts can change is refused' ($message -match [regex]::Escape($configJson) -and $message -match 'Users') $message
        & icacls $configJson /remove:g $users /Q | Out-Null
        $message = Get-Failure { Assert-KgSafeDockerPlugins -ConfigFolder $config -Folders @() }
        Check 'docker: a locked configuration passes' ($message -eq '') $message
        Grant $config '(WD)'
        $message = Get-Failure { Assert-KgSafeDockerPlugins -ConfigFolder $config -Folders @() }
        Check 'docker: a configuration folder in which other accounts can create files is refused' ($message -match "$([regex]::Escape($config)) \(the Docker configuration" -and $message -match 'Users') $message
        $missingConfig = Join-Path $programData 'no-docker-config'
        $message = Get-Failure { Assert-KgSafeDockerPlugins -ConfigFolder $missingConfig -Folders @() }
        Check 'docker: a missing configuration folder that other accounts can create is refused' ($message -match [regex]::Escape($missingConfig) -and $message -match 'does not exist') $message
        [System.IO.File]::WriteAllText($configJson, '{ not json')
        $message = Get-Failure { Get-KgDockerPluginFolders -ConfigFolder $config -ProgramData $programData -ProgramFiles $programFiles }
        Check 'docker: a config.json that cannot be read is an error' ($message -match 'cliPluginsExtraDirs') $message
    }
    else {
        Write-Host '  skip folder rights, PATH and Docker plug-in folders (Windows only)'
    }

    # --- build.ps1: -VersionOverride is refused in a build that signs, before the build starts. The signing command
    # names a missing file, so that nothing could be signed even if the check failed.
    $env:KEYSGATEWAY_SIGN_PE_CMD = Join-Path $work 'no-signing-command.cmd'
    $pwshPath = Join-Path $PSHOME $(if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' })
    $artifacts = Join-Path $work 'artifacts-override'
    $output = @(& $pwshPath -NoProfile -NonInteractive -File $buildScript -Targets linux-x64 -Packages xcopy -VersionOverride 99.0.0 -ArtifactsDir $artifacts 2>&1 |
            ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    Check '-VersionOverride in a build that signs is refused' ($code -eq 1 -and ($output -join "`n") -match '-VersionOverride is refused in a build that signs') ($output -join ' | ')
    Check 'the -VersionOverride refusal comes before the build starts' (-not (Test-Path -LiteralPath (Join-Path $artifacts 'publish')))
    $env:KEYSGATEWAY_SIGN_PE_CMD = $saved['KEYSGATEWAY_SIGN_PE_CMD']

    # --- The manifest's SDK comes from the repository root (its global.json), not from the caller's current folder.
    $elsewhere = Join-Path $work 'other-sdk'
    New-Item -ItemType Directory -Path $elsewhere | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $elsewhere 'global.json'), '{ "sdk": { "version": "1.0.100", "rollForward": "disable" } }')
    Push-Location -LiteralPath (Get-KgRepoRoot)
    try { $rootSdk = "$(& (Resolve-KgTool -Name 'dotnet') --version 2>$null)".Trim() } finally { Pop-Location }
    Push-Location -LiteralPath $elsewhere
    try { $sdk = Get-KgSdkVersion } finally { Pop-Location }
    Check 'the SDK version is that of the repository root, whatever the current folder' ($sdk -eq $rootSdk -and $sdk -ne 'unknown') "$sdk / $rootSdk"

    # --- MSBuild's upward search: a Directory.Build.targets and a Directory.Build.rsp in a folder above a project are
    # used, unless the project's folder has its own (the repository's empty ones) or -noAutoResponse is given.
    $probeParent = Join-Path $work 'probe-parent'
    $probe = Join-Path $probeParent 'checkout'
    New-Item -ItemType Directory -Path $probe | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $probeParent 'Directory.Build.targets'), '<Project><PropertyGroup><PlantedTargets>planted</PlantedTargets></PropertyGroup></Project>')
    [System.IO.File]::WriteAllText((Join-Path $probeParent 'Directory.Build.rsp'), '-p:PlantedRsp=planted')
    [System.IO.File]::WriteAllText((Join-Path $probe 'probe.proj'), @'
<Project>
  <Import Project="$(MSBuildExtensionsPath)/$(MSBuildToolsVersion)/Microsoft.Common.props" />
  <Target Name="Probe"><Message Importance="high" Text="PROBE targets=[$(PlantedTargets)] rsp=[$(PlantedRsp)]" /></Target>
  <Import Project="$(MSBuildToolsPath)/Microsoft.Common.targets" />
</Project>
'@)
    $dotnet = Resolve-KgTool -Name 'dotnet'
    function Invoke-Probe([string[]] $Extra = @()) {
        $lines = @(& $dotnet msbuild (Join-Path $probe 'probe.proj') -t:Probe -nologo -nr:false -v:m @Extra 2>&1 | ForEach-Object { "$_" })
        return (@($lines | Where-Object { $_ -match 'PROBE ' }) -join ' ') + $(if ($LASTEXITCODE -ne 0) { " (exit ${LASTEXITCODE}: $($lines -join ' | '))" } else { '' })
    }
    $result = Invoke-Probe
    Check 'msbuild: without the root files, a Directory.Build.targets and .rsp above the project are used' ($result -match 'targets=\[planted\] rsp=\[planted\]') $result
    $result = Invoke-Probe @('-noAutoResponse')
    Check 'msbuild: -noAutoResponse keeps the Directory.Build.rsp above the project out' ($result -match 'rsp=\[\]') $result
    foreach ($name in 'Directory.Build.targets', 'Directory.Build.rsp') {
        Copy-Item -LiteralPath (Join-Path (Get-KgRepoRoot) $name) -Destination (Join-Path $probe $name)
    }
    $result = Invoke-Probe
    Check 'msbuild: the repository''s own Directory.Build.targets and .rsp stop the upward search' ($result -match 'targets=\[\] rsp=\[\]') $result
    $kgBuild = Join-Path (Get-KgRepoRoot) 'setup' 'Common' 'KgBuild.psm1'
    $publishes = @(Select-String -LiteralPath $kgBuild -Pattern "^\s*'publish', \`$script:").Count
    Check 'every publish (the server, the licence checker) passes -noAutoResponse' ($publishes -eq 2 -and
        @(Select-String -LiteralPath $kgBuild -Pattern "^\s*'-noAutoResponse'").Count -eq $publishes) "$publishes publishes"

    # --- build.ps1: the bypass is refused with -RequireSigning, before anything runs. The signing command names a
    # missing file, so that nothing could be signed even if the check failed.
    $env:KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING = '1'
    $env:KEYSGATEWAY_SIGN_PE_CMD = Join-Path $work 'no-signing-command.cmd'
    $pwsh = Join-Path $PSHOME $(if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' })
    $output = @(& $pwsh -NoProfile -NonInteractive -File $buildScript -Targets linux-x64 -Packages xcopy -RequireSigning -ArtifactsDir (Join-Path $work 'artifacts') 2>&1 |
            ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    Check 'KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING with -RequireSigning is refused' ($code -eq 1 -and ($output -join "`n") -match 'KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING is refused with -RequireSigning') ($output -join ' | ')
    Check 'the refusal comes before the build starts' (-not (Test-Path -LiteralPath (Join-Path $work 'artifacts')))
    $env:KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING = $saved['KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING']
    $env:KEYSGATEWAY_SIGN_PE_CMD = $saved['KEYSGATEWAY_SIGN_PE_CMD']

    # --- The checkout: a temporary repository with a bare repository as origin.
    $env:GIT_CONFIG_GLOBAL = Join-Path $work 'gitconfig'
    $env:GIT_CONFIG_NOSYSTEM = '1'
    Set-Content -LiteralPath $env:GIT_CONFIG_GLOBAL -Value @('[user]', '    name = KeysGateway test', '    email = test@example.invalid', '[init]', '    defaultBranch = main')
    $repo = Join-Path $work 'repo'
    $origin = Join-Path $work 'origin.git'
    function Invoke-Git { & $git -C $repo @args 2>&1 | Out-Null; if ($LASTEXITCODE -ne 0) { throw "git $($args -join ' ') failed." } }
    function New-RepoFile([string] $Relative, [string] $Text = 'x') {
        $path = Join-Path $repo $Relative
        New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force | Out-Null
        [System.IO.File]::WriteAllText($path, $Text)
    }
    New-Item -ItemType Directory -Path $repo | Out-Null
    & $git init -q --bare $origin
    Invoke-Git init -q
    Copy-Item -LiteralPath (Join-Path (Get-KgRepoRoot) '.gitignore') -Destination (Join-Path $repo '.gitignore')
    New-RepoFile 'Directory.Build.props' '<Project />'
    New-RepoFile 'src/App/App.csproj' '<Project Sdk="Microsoft.NET.Sdk" />'
    New-RepoFile 'tests/App.Tests/App.Tests.csproj' '<Project Sdk="Microsoft.NET.Sdk" />'
    Invoke-Git add -A
    Invoke-Git commit -q -m 'first'
    Invoke-Git tag -a v1.0.0 -m 'release 1.0.0'
    Invoke-Git remote add origin $origin
    Invoke-Git push -q origin main --tags
    $head = "$(& $git -C $repo rev-parse HEAD)".Trim()
    $checkout = { Assert-KgReleaseCheckout -Version '1.0.0' -RepoRoot $repo }

    $message = Get-Failure $checkout
    Check 'a clean checkout at its published annotated tag passes' ($message -eq '') $message
    Check 'the remote tag is peeled to the commit' ((Get-KgRemoteTagCommit -Tag 'v1.0.0' -RepoRoot $repo) -eq $head)

    New-RepoFile 'src/App/obj/App.csproj.nuget.g.props' '<Project />'
    New-RepoFile 'src/App/bin/Release/App.dll'
    New-RepoFile 'tests/App.Tests/obj/project.assets.json' '{}'
    Check 'ignored files under src/ are found' (@(Get-KgIgnoredBuildInputs -RepoRoot $repo).Count -gt 0)
    Clear-KgBuildOutputs -RepoRoot $repo
    Check 'bin and obj folders under src/ and tests/ are deleted' (-not (Test-Path -LiteralPath (Join-Path $repo 'src/App/obj')) -and
        -not (Test-Path -LiteralPath (Join-Path $repo 'src/App/bin')) -and -not (Test-Path -LiteralPath (Join-Path $repo 'tests/App.Tests/obj')))
    Check 'after that the checkout passes' ((Get-Failure $checkout) -eq '')

    New-RepoFile 'src/App/Debug/Directory.Build.props' '<Project />'
    $message = Get-Failure $checkout
    Check 'an ignored *.props under src/ is refused' ($message -match 'ignored files' -and $message -match 'src/App/Debug/') $message
    Remove-Item -LiteralPath (Join-Path $repo 'src/App/Debug') -Recurse -Force

    New-RepoFile 'src/App/App.csproj.user' '<Project />'
    $message = Get-Failure $checkout
    Check 'an ignored *.csproj.user under src/ is refused' ($message -match 'src/App/App.csproj.user') $message
    Remove-Item -LiteralPath (Join-Path $repo 'src/App/App.csproj.user')

    New-RepoFile 'App.slnx.user' '<Project />'
    $message = Get-Failure $checkout
    Check 'an ignored *.user at the root is refused' ($message -match 'App.slnx.user') $message
    Remove-Item -LiteralPath (Join-Path $repo 'App.slnx.user')

    New-RepoFile 'Directory.Build.rsp' '-p:Evil=1'
    $message = Get-Failure $checkout
    Check 'an untracked Directory.Build.rsp is refused' ($message -match 'clean checkout') $message
    Remove-Item -LiteralPath (Join-Path $repo 'Directory.Build.rsp')
    Check 'the checkout passes again' ((Get-Failure $checkout) -eq '')

    # Files that 'git status' does not look at: a local change to them would go into the build unseen.
    foreach ($mark in @(@('--skip-worktree', '--no-skip-worktree', 'src/App/App.csproj'), @('--assume-unchanged', '--no-assume-unchanged', 'Directory.Build.props'))) {
        Invoke-Git update-index $mark[0] $mark[2]
        New-RepoFile $mark[2] '<Project><Target Name="Evil" /></Project>'
        Check "a change hidden by $($mark[0]) is not seen by git status" (-not "$(& $git -C $repo status --porcelain)")
        $message = Get-Failure $checkout
        Check "a file marked $($mark[0].TrimStart('-')) is refused" ($message -match 'skip-worktree or assume-unchanged' -and $message -match [regex]::Escape($mark[2])) $message
        Invoke-Git update-index $mark[1] $mark[2]
        Invoke-Git checkout -- $mark[2]
    }
    Check 'with the marks cleared the checkout passes' ((Get-Failure $checkout) -eq '')

    # The remote: a tag that points elsewhere there, a missing tag, an origin that cannot be reached.
    New-RepoFile 'src/App/Other.cs' 'class Other {}'
    Invoke-Git add -A
    Invoke-Git commit -q -m 'second'
    $second = "$(& $git -C $repo rev-parse HEAD)".Trim()
    Invoke-Git push -q -f origin "${second}:refs/tags/v1.0.0"
    Invoke-Git checkout -q v1.0.0
    $message = Get-Failure $checkout
    Check 'a tag that points at another commit on origin is refused' ($message -match "points at $second, not at HEAD") $message
    Invoke-Git push -q origin ':refs/tags/v1.0.0'
    $message = Get-Failure $checkout
    Check 'a tag that is missing on origin is refused' ($message -match 'has no tag v1.0.0') $message
    Invoke-Git push -q origin 'refs/tags/v1.0.0'
    Check 'with the tag published again the checkout passes' ((Get-Failure $checkout) -eq '')
    Invoke-Git remote set-url origin (Join-Path $work 'missing.git')
    $message = Get-Failure $checkout
    Check 'an origin that cannot be reached is refused' ($message -match "remote 'origin' could not be read") $message
    Invoke-Git remote set-url origin $origin

    # A bin folder with tracked files is not deleted.
    Invoke-Git checkout -q main
    New-RepoFile 'src/Lib/bin/keep.txt'
    Invoke-Git add -f 'src/Lib/bin/keep.txt'
    Invoke-Git commit -q -m 'tracked bin'
    $message = Get-Failure { Clear-KgBuildOutputs -RepoRoot $repo }
    Check 'a bin folder with tracked files is not deleted' ($message -match 'tracked files' -and (Test-Path -LiteralPath (Join-Path $repo 'src/Lib/bin/keep.txt'))) $message
}
finally {
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    if ($script:lockedRoot) { Remove-Item -LiteralPath $script:lockedRoot -Recurse -Force -ErrorAction SilentlyContinue }
}

if ($script:failures.Count -gt 0) {
    Write-Host "Build trust tests FAILED: $($script:failures -join '; ')"
    exit 1
}
Write-Host 'Build trust tests passed.'
exit 0
