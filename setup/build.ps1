#Requires -Version 7.3
<#
.SYNOPSIS
    Builds the KeysGateway packages: publish, stage, manifest, signing, packaging.
.DESCRIPTION
    For every target runtime identifier the server is published self-contained, the result is staged (symbols,
    configuration files and documentation XML removed, license files added), a build manifest is written, the Windows
    binaries are signed, and the requested packages are made. For every target the licence checker that the installers
    run before they install (KeysGateway.LicenseCheck) is published too, with the same version and release date, and
    signed with the binaries on Windows. Outputs are below the artifacts directory:
      publish/<rid>/   the raw dotnet publish output
      stage/<rid>/     the cleaned, signed stage that every package is made from
      work/licensecheck/<rid>/
                       the licence checker: KeysGateway.LicenseCheck.exe (Windows) or KeysGateway.LicenseCheck (Linux),
                       one trimmed self-contained file; not part of the stage, the XCOPY package or the image
      packages/        keysgateway-<version>-<rid>.zip|.tar.gz and SHA256SUMS (emptied at the start of each build, so
                       it holds exactly the packages of this run)
      logs/            build-<timestamp>.log
    The version is <Version> in Directory.Build.props. The release date, compiled into the server and the licence
    checker and recorded in the build manifest (releaseDate), is the UTC date of the HEAD commit (Get-KgReleaseDate).
.PARAMETER Targets
    Runtime identifiers (win-x64, win-arm64, linux-x64, linux-arm64) separated by commas, or all, windows, linux. Default: all.
.PARAMETER Packages
    xcopy, windows, linux (comma separated) or all. Default: xcopy. 'windows' calls setup/Windows/make-setup-windows.ps1
    (Inno Setup installers); 'linux' calls setup/Linux/make-packages-linux.ps1 (.deb and .rpm).
.PARAMETER SkipPublish
    Reuse artifacts/publish/<rid> from an earlier run.
.PARAMETER RequireSigning
    Fail the build when no signing command is configured (without this switch that only skips signing, and the build
    reports UNSIGNED). A configured command that fails always fails the build; use -SkipSigning to build unsigned.
    Applies to the Windows binaries (KEYSGATEWAY_SIGN_PE_CMD) and, with -Packages linux, to the Linux packages and
    SHA256SUMS (KEYSGATEWAY_SIGN_LINUX_CMD).
    A build that signs (with this switch, or whenever a signing command is configured and -SkipSigning is not given)
    refuses to start unless:
      - no PATH folder can be written by accounts other than SYSTEM, Administrators, TrustedInstaller and the current
        user, and the signing commands and every program the build runs (dotnet, git, docker, ssh, scp, pwsh, bsdtar)
        cannot be changed by them, nor (with Linux packages built in a container) the folders the Docker CLI loads its
        plug-ins from and its configuration; the programs are then run by their full paths;
      - nobody else can change the checkout, the artifacts folder or the NuGet packages folder (NUGET_PACKAGES, set to
        the default folder when it is not set, so that no NuGet.Config can move it), nor create files in a folder above
        the checkout or the artifacts folder, and no folder above the checkout holds a file that MSBuild, NuGet or the
        dotnet host read; every file and folder in the checkout and the artifacts folder belongs to SYSTEM,
        Administrators, TrustedInstaller or the current user and gives nobody else write access; this is checked
        again right before each signing step;
      - the checkout is clean, has no files marked skip-worktree or assume-unchanged, holds no ignored files that the
        build could read (every bin and obj folder under src/ and tests/ is deleted first), HEAD carries the tag
        v<Version>, and the tag v<Version> on the remote origin points at HEAD too. -SkipPublish is refused, because
        the publish output would not come from this checkout.
    -VersionOverride is refused in such a build.
    KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING=1 lifts the checkout checks for a test of the signing set-up; it is refused
    together with -RequireSigning, so a release build always has them.
.PARAMETER SkipSigning
    Do not sign (for local builds when the signing command is configured but unusable, for example without the token).
.PARAMETER LinuxBuild
    How the Linux packages are made: container (default) or remote. Passed to the Linux packager.
.PARAMETER LinuxBuildHosts
    For -LinuxBuild remote: the build host per architecture, @{ x64 = 'user@host'; arm64 = 'user@host' } (or the string
    'x64=user@host,arm64=user@host'). Passed to the Linux packager.
.PARAMETER DockerContext
    The Docker context to use for container builds. Passed to the Linux packager.
.PARAMETER VersionOverride
    TEST ONLY: builds with this version instead of the one in Directory.Build.props, to produce an "older" or "newer"
    build for upgrade tests. Refused in a build that signs (add -SkipSigning).
.PARAMETER ArtifactsDir
    The output directory. Default: <repository>/artifacts.
.PARAMETER InnoSetupPath
    Inno Setup's folder or ISCC.exe for the Windows installer. Default: KEYSGATEWAY_ISCC, then C:\Libs\Inno Setup 6,
    then the registered Inno Setup 6 installation, then Program Files.
#>
[CmdletBinding()]
param(
    # Arrays, so that both `-Targets a,b` (an array when called from PowerShell) and `-Targets "a,b"` (one string from
    # the command line) work; each element is split again below.
    [string[]] $Targets = 'all',
    [string[]] $Packages = 'xcopy',
    [switch] $SkipPublish,
    [switch] $RequireSigning,
    [switch] $SkipSigning,
    [string] $LinuxBuild = 'container',
    [object] $LinuxBuildHosts,
    [string] $DockerContext,
    [string] $VersionOverride,
    [string] $ArtifactsDir,
    [string] $InnoSetupPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$transcript = $false
$savedSigningBuild = $env:KEYSGATEWAY_SIGNING_BUILD
$savedNuGetPackages = $env:NUGET_PACKAGES
try {
    # A release build always has the checkout checks; the bypass is only for a test-signed build (checked before
    # anything else, so that nothing runs with it).
    if ($RequireSigning -and $env:KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING) {
        throw 'KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING is refused with -RequireSigning: a release build is made from a clean checkout of its published tag. Unset the variable, or leave out -RequireSigning for a test-signed build.'
    }
    Import-Module (Join-Path $PSScriptRoot 'Common' 'KgBuild.psm1') -Force
    # The tool trees found safe (dotnet's folder, Git) are checked once per build, also across the module's re-imports
    # by sign.ps1 and the packagers; a new build checks them again.
    Start-KgToolTreeCache
    $repo = Get-KgRepoRoot
    if (-not $ArtifactsDir) { $ArtifactsDir = Join-Path $repo 'artifacts' }
    $ArtifactsDir = [System.IO.Path]::GetFullPath($ArtifactsDir)
    $logs = Join-Path $ArtifactsDir 'logs'
    New-Item -ItemType Directory -Path $logs -Force | Out-Null
    $logFile = Join-Path $logs ('build-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
    Start-Transcript -LiteralPath $logFile | Out-Null
    $transcript = $true

    # --- Validate the parameters before building anything.
    $allRids = Get-KgRids
    $requested = @($Targets -split '[,;\s]+' | Where-Object { $_ })
    if ($requested.Count -eq 0) { throw 'No targets given.' }
    $rids = [System.Collections.Generic.List[string]]::new()
    foreach ($t in $requested) {
        $expanded = switch ($t.ToLowerInvariant()) {
            'all' { $allRids }
            'windows' { $allRids | Where-Object { $_ -like 'win-*' } }
            'linux' { $allRids | Where-Object { $_ -like 'linux-*' } }
            default {
                if ($allRids -notcontains $t.ToLowerInvariant()) {
                    throw "Unknown target '$t'. Use $($allRids -join ', '), all, windows or linux."
                }
                $t.ToLowerInvariant()
            }
        }
        foreach ($r in $expanded) { if (-not $rids.Contains($r)) { $rids.Add($r) } }
    }

    $kinds = [System.Collections.Generic.List[string]]::new()
    foreach ($p in @($Packages -split '[,;\s]+' | Where-Object { $_ })) {
        $expanded = switch ($p.ToLowerInvariant()) {
            'all' { @('xcopy', 'windows', 'linux') }
            { $_ -in 'xcopy', 'windows', 'linux' } { $p.ToLowerInvariant() }
            default { throw "Unknown package kind '$p'. Use xcopy, windows, linux or all." }
        }
        foreach ($k in $expanded) { if (-not $kinds.Contains($k)) { $kinds.Add($k) } }
    }
    if ($kinds.Count -eq 0) { throw 'No packages given.' }
    # A bad installer translation fails here, before the long build.
    if ($kinds.Contains('windows') -or $kinds.Contains('linux')) {
        Import-Module (Join-Path $PSScriptRoot 'Localization' 'SetupMessages.psm1') -Force
        Test-SetupMessages
    }
    # The Windows installer needs Inno Setup and an Inno message file for every translated language.
    $iscc = $null
    if ($kinds.Contains('windows')) {
        $iscc = Find-KgInnoCompiler -InnoSetupPath $InnoSetupPath
        Test-InnoLanguageFiles -InnoDirectory (Split-Path -Parent $iscc)
    }
    if ($SkipSigning -and $RequireSigning) { throw '-SkipSigning and -RequireSigning exclude each other.' }
    if ($RequireSigning -and $kinds.Contains('linux') -and -not $env:KEYSGATEWAY_SIGN_LINUX_CMD) {
        throw '-RequireSigning with -Packages linux needs KEYSGATEWAY_SIGN_LINUX_CMD (the Linux signing command).'
    }
    if ($RequireSigning -and $env:KEYSGATEWAY_SIGN_LINUX_KEY) {
        throw 'KEYSGATEWAY_SIGN_LINUX_KEY is for tests with a throwaway key only and is refused with -RequireSigning; unset it.'
    }
    # Signing happens with -RequireSigning, and also without it whenever a signing command is configured.
    $willSign = -not $SkipSigning -and ($RequireSigning -or $env:KEYSGATEWAY_SIGN_PE_CMD -or $env:KEYSGATEWAY_SIGN_LINUX_CMD -or
        ($IsWindows -and (Test-Path -LiteralPath 'C:\Tools\sign_pe.cmd' -PathType Leaf)))
    if ($LinuxBuild -notin 'container', 'remote') { throw "Unknown -LinuxBuild '$LinuxBuild'. Use container or remote." }
    # A signed build carries the version of Directory.Build.props at its tag; another version is for unsigned test builds.
    if ($willSign -and $VersionOverride) {
        throw '-VersionOverride is refused in a build that signs: a signed build has the version in Directory.Build.props. Leave it out, or add -SkipSigning for a test build.'
    }
    if ($willSign) {
        # The signing key is available while the build runs: nothing it runs may be replaceable by another local
        # account. From here on every program run by name is resolved to a full path and checked (Resolve-KgTool),
        # here and in the packagers and sign.ps1, which inherit the variable.
        $env:KEYSGATEWAY_SIGNING_BUILD = '1'
        # The packages are compiled from the NuGet packages folder. NUGET_PACKAGES takes precedence over the
        # globalPackagesFolder of every NuGet.Config, so a NuGet.Config elsewhere cannot point the restore at another
        # folder; it is the default folder in the build account's profile unless the variable is already set.
        if (-not $env:NUGET_PACKAGES) { $env:NUGET_PACKAGES = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.nuget' 'packages' }
        $buildFolders = @($repo, $ArtifactsDir, $env:NUGET_PACKAGES)
        # Checked down to every file: an account that created an item there before the folders were locked still owns it.
        $treeFolders = @($repo, $ArtifactsDir)
        $problems = [System.Collections.Generic.List[string]]::new()
        $checks = [System.Collections.Generic.List[scriptblock]]::new()
        $checks.Add({ Assert-KgSafePath })
        # Any account that can change the checkout or the artifacts folder could replace a staged file between staging
        # and signing, and it would be signed; one that can add a file to a folder above the checkout could add a
        # Directory.Build.targets or a NuGet.Config that the build reads. Checked again before each signing step.
        $checks.Add({ Assert-KgSigningInputs -Folders $buildFolders -TreeFolders $treeFolders })
        $checks.Add({ [void] (Resolve-KgTool -Name 'dotnet') })
        $checks.Add({ [void] (Resolve-KgTool -Name 'git' -Optional) })
        if (@($rids | Where-Object { $_ -like 'win-*' }).Count -gt 0) {
            $checks.Add({ $pe = Get-KgPeSigningCommand; if ($pe) { Assert-KgTrustedTool -Path $pe -What 'The signing command (KEYSGATEWAY_SIGN_PE_CMD)' } })
        }
        if ($kinds.Contains('windows')) { $checks.Add({ [void] (Resolve-KgTool -Name 'pwsh') }) }
        if ($kinds.Contains('linux')) {
            $checks.Add({ [void] (Get-KgLinuxSigningCommand) })
            if ($env:KEYSGATEWAY_BSDTAR) { $checks.Add({ [void] (Resolve-KgTool -Name $env:KEYSGATEWAY_BSDTAR -What 'bsdtar (KEYSGATEWAY_BSDTAR)') }) }
            if ($LinuxBuild -eq 'container') {
                $checks.Add({ [void] (Resolve-KgTool -Name $(if ($env:KEYSGATEWAY_DOCKER) { [System.IO.Path]::GetFullPath($env:KEYSGATEWAY_DOCKER) } else { 'docker' }) -Optional) })
                # Every docker command loads CLI plug-ins (docker build runs docker-buildx) from folders outside PATH.
                $checks.Add({ Assert-KgSafeDockerPlugins })
            }
            else {
                $checks.Add({ [void] (Resolve-KgTool -Name $(if ($env:KEYSGATEWAY_SSH) { $env:KEYSGATEWAY_SSH } else { 'ssh' }) -Optional) })
                $checks.Add({ [void] (Resolve-KgTool -Name 'scp' -Optional) })
            }
        }
        foreach ($check in $checks) {
            try { & $check } catch { $problems.Add($_.Exception.Message) }
        }
        if ($problems.Count -gt 0) {
            throw "This build would sign, and other local accounts could change what it runs:`n$($problems -join "`n")`nFix these, or use -SkipSigning for an unsigned build."
        }
        # A signed build is made from a clean checkout of its published tag, so that it can be rebuilt and checked.
        if ($env:KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING) {
            Write-Host 'KEYSGATEWAY_ALLOW_UNTAGGED_SIGNING is set: the checkout is not checked (a test-signed build, never a release).'
        }
        else {
            if ($SkipPublish) { throw '-SkipPublish is refused in a build that signs: the publish output must come from this checkout. Leave it out, or use -SkipSigning.' }
            try {
                Clear-KgBuildOutputs
                Assert-KgReleaseCheckout -Version (Get-KgVersion)
            }
            catch { throw "$($_.Exception.Message) Use -SkipSigning for an unsigned build of this checkout." }
        }
    }

    if ($DockerContext -and $DockerContext -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]*$') {
        throw "'$DockerContext' is not a valid Docker context name."
    }
    $hosts = @{}
    if ($null -ne $LinuxBuildHosts) {
        if ($LinuxBuildHosts -is [string]) {
            foreach ($pair in ($LinuxBuildHosts -split '[,;]' | Where-Object { $_.Trim() })) {
                $kv = $pair.Split('=', 2)
                if ($kv.Count -ne 2) { throw "-LinuxBuildHosts entry '$pair' is not architecture=host." }
                $hosts[$kv[0].Trim()] = $kv[1].Trim()
            }
        }
        elseif ($LinuxBuildHosts -is [System.Collections.IDictionary]) {
            foreach ($key in $LinuxBuildHosts.Keys) { $hosts["$key"] = "$($LinuxBuildHosts[$key])".Trim() }
        }
        else { throw '-LinuxBuildHosts must be a hashtable or a string such as x64=user@host,arm64=user@host.' }
        foreach ($key in $hosts.Keys) {
            if ($key -notin 'x64', 'arm64') { throw "-LinuxBuildHosts: unknown architecture '$key' (use x64 or arm64)." }
            if ($hosts[$key] -notmatch '^([^\s@]+@)?[^\s@]+$') { throw "-LinuxBuildHosts: '$($hosts[$key])' is not a valid [user@]host." }
        }
    }
    $linuxRids = @($rids | Where-Object { $_ -like 'linux-*' })
    $windowsRids = @($rids | Where-Object { $_ -like 'win-*' })
    if ($kinds.Contains('linux') -and $LinuxBuild -eq 'remote') {
        foreach ($r in $linuxRids) {
            if (-not $hosts.ContainsKey($r.Split('-')[1])) { throw "-LinuxBuild remote needs a host for $($r.Split('-')[1]) in -LinuxBuildHosts." }
        }
        # Every build host must answer before the long build starts (the packager probes again before each use).
        $needed = [ordered]@{}
        foreach ($r in $linuxRids) {
            $target = $hosts[$r.Split('-')[1]]
            $needed[$target] = if ($needed.Contains($target)) { "$($needed[$target]), $r packages" } else { "$r packages" }
        }
        Wait-KgSshHost -Hosts $needed
    }

    if ($VersionOverride) {
        Assert-KgVersionText $VersionOverride
        $version = $VersionOverride
        Write-Host "TEST BUILD: version overridden to $version (Directory.Build.props says $(Get-KgVersion))."
    }
    else {
        $version = Get-KgVersion
    }
    # One release date for every publish of this build: the server and the licence checker must agree.
    $releaseDate = Get-KgReleaseDate

    # Right before each signing step the folders are checked again: a file added above the checkout while the build
    # ran (a publish takes minutes) would have been read by the build. The checkout's own Directory.Build.targets and
    # Directory.Build.rsp and -noAutoResponse already keep MSBuild from reading such files; a NuGet.Config cannot be
    # kept out that way.
    $recheck = {
        param([string] $Step)
        if (-not $willSign) { return }
        try { Assert-KgSigningInputs -Folders $buildFolders -TreeFolders $treeFolders }
        catch { throw "Before $Step`: $($_.Exception.Message)" }
    }

    $windowsPackager = Join-Path $PSScriptRoot 'Windows' 'make-setup-windows.ps1'
    $linuxPackager = Join-Path $PSScriptRoot 'Linux' 'make-packages-linux.ps1'
    if ($kinds.Contains('windows')) {
        if ($windowsRids.Count -eq 0) { throw "-Packages windows needs a Windows target." }
        if (-not (Test-Path -LiteralPath $windowsPackager)) { throw "The Windows packager $windowsPackager is missing." }
    }
    if ($kinds.Contains('linux')) {
        if ($linuxRids.Count -eq 0) { throw "-Packages linux needs a Linux target." }
        if (-not (Test-Path -LiteralPath $linuxPackager)) { throw "The Linux packages are not implemented yet ($linuxPackager is missing)." }
    }
    if ($kinds.Contains('xcopy') -and $rids.Count -eq 0) { throw 'Nothing to build.' }

    Write-Host "KeysGateway build $version (release date $releaseDate) for $($rids -join ', '); packages: $($kinds -join ', '). Log: $logFile"
    $publishRoot = Join-Path $ArtifactsDir 'publish'
    $stageRoot = Join-Path $ArtifactsDir 'stage'
    $packagesDir = Join-Path $ArtifactsDir 'packages'
    $workRoot = Join-Path $ArtifactsDir 'work'
    New-Item -ItemType Directory -Path $packagesDir -Force | Out-Null
    Get-ChildItem -LiteralPath $packagesDir -Force | Remove-Item -Recurse -Force
    $unsigned = [System.Collections.Generic.List[string]]::new()
    # The licence checker per runtime identifier (rid -> path of the executable), for the installer packagers.
    $licenseCheckRoot = Join-Path $workRoot 'licensecheck'
    $licenseChecks = [ordered]@{}

    # --- Publish, stage, manifest, sign.
    $signScript = Join-Path $PSScriptRoot 'sign.ps1'
    foreach ($rid in $rids) {
        Write-Host "=== $rid"
        $publish = Join-Path $publishRoot $rid
        $stage = Join-Path $stageRoot $rid
        if ($SkipPublish) {
            if (-not (Test-Path -LiteralPath $publish)) { throw "-SkipPublish: $publish does not exist; publish first." }
        }
        else {
            Invoke-KgPublish -Rid $rid -Out $publish -Version $version -ReleaseDate $releaseDate
        }
        $licenseCheckDir = Join-Path $licenseCheckRoot $rid
        $licenseCheck = Join-Path $licenseCheckDir $(if ($rid -like 'win-*') { 'KeysGateway.LicenseCheck.exe' } else { 'KeysGateway.LicenseCheck' })
        if ($SkipPublish) {
            if (-not (Test-Path -LiteralPath $licenseCheck -PathType Leaf)) { throw "-SkipPublish: $licenseCheck does not exist; publish first." }
        }
        else {
            $licenseCheck = [string] (Invoke-KgPublishLicenseCheck -Rid $rid -Out $licenseCheckDir -Version $version -ReleaseDate $releaseDate | Select-Object -Last 1)
        }
        $licenseChecks[$rid] = $licenseCheck
        New-KgStage -Publish $publish -Stage $stage -Version $version
        $signed = $false
        if ($rid -like 'win-*' -and -not $SkipSigning) {
            $toSign = @(Get-ChildItem -LiteralPath $stage -File | Where-Object { $_.Name -like 'KeysGateway*.dll' -or $_.Name -eq 'KeysGateway.Server.exe' } |
                    ForEach-Object { $_.FullName })
            if ($toSign.Count -eq 0) { throw "No KeysGateway binaries to sign were found in the stage of $rid." }
            # The licence checker ships inside the signed installer and runs from Setup's temporary folder: signed with
            # the same command, in the same call.
            $toSign += $licenseCheck
            & $recheck "signing the binaries of $rid"
            $signArguments = @{ Files = $toSign }
            if ($RequireSigning) { $signArguments['Require'] = $true }
            $global:LASTEXITCODE = 0
            $result = @(& $signScript @signArguments)
            if ($LASTEXITCODE -ne 0) { throw "Signing failed for $rid." }
            $signed = [bool] ($result | Select-Object -Last 1)
        }
        if ($rid -like 'win-*' -and -not $signed) { $unsigned.Add($rid) }
        Write-KgManifest -Stage $stage -Rid $rid -Version $version -ReleaseDate $releaseDate -Signed $signed
        Assert-KgStage -Stage $stage -Rid $rid -Version $version
    }

    # --- Packages.
    $made = [System.Collections.Generic.List[string]]::new()
    if ($kinds.Contains('xcopy')) {
        foreach ($rid in $rids) {
            $archive = & (Join-Path $PSScriptRoot 'Xcopy' 'make-xcopy.ps1') -Stage (Join-Path $stageRoot $rid) -Rid $rid -Version $version `
                -PackagesDir $packagesDir -WorkDir (Join-Path $workRoot 'xcopy')
            $made.Add([string] ($archive | Select-Object -Last 1))
        }
    }
    # The platform packagers take the stage directories; they are called only when they exist (see the README).
    if ($kinds.Contains('windows')) {
        & $recheck 'the Windows installers'
        $global:LASTEXITCODE = 0
        $windowsChecks = [ordered]@{}
        foreach ($rid in $windowsRids) { $windowsChecks[$rid] = $licenseChecks[$rid] }
        & $windowsPackager -StageRoot $stageRoot -Rids $windowsRids -Version $version -PackagesDir $packagesDir -ArtifactsDir $ArtifactsDir -LicenseChecks $windowsChecks -InnoSetupPath $iscc
        if ($LASTEXITCODE -ne 0) { throw "The Windows packager failed (exit code $LASTEXITCODE)." }
    }
    if ($kinds.Contains('linux')) {
        $linuxChecks = [ordered]@{}
        foreach ($rid in $linuxRids) { $linuxChecks[$rid] = $licenseChecks[$rid] }
        $linuxArguments = @{ StageRoot = $stageRoot; Rids = $linuxRids; Version = $version; PackagesDir = $packagesDir; ArtifactsDir = $ArtifactsDir; LinuxBuild = $LinuxBuild; LicenseChecks = $linuxChecks }
        if ($hosts.Count -gt 0) { $linuxArguments['LinuxBuildHosts'] = $hosts }
        if ($DockerContext) { $linuxArguments['DockerContext'] = $DockerContext }
        if ($RequireSigning) { $linuxArguments['RequireSigning'] = $true }
        if ($SkipSigning) { $linuxArguments['SkipSigning'] = $true }
        & $recheck 'the Linux packages'
        $global:LASTEXITCODE = 0
        & $linuxPackager @linuxArguments
        if ($LASTEXITCODE -ne 0) { throw "The Linux packager failed (exit code $LASTEXITCODE)." }
        # The packager signs only when KEYSGATEWAY_SIGN_LINUX_CMD is set (and fails if signing fails).
        if ($SkipSigning -or -not $env:KEYSGATEWAY_SIGN_LINUX_CMD) { $unsigned.Add('Linux packages') }
    }

    # --- Checksums of everything in the packages directory.
    $sums = foreach ($file in (Get-ChildItem -LiteralPath $packagesDir -File | Where-Object { $_.Name -ne 'SHA256SUMS' } | Sort-Object Name)) {
        '{0}  {1}' -f (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $file.Name
    }
    [System.IO.File]::WriteAllText((Join-Path $packagesDir 'SHA256SUMS'), (($sums -join "`n") + "`n"), [System.Text.UTF8Encoding]::new($false))
    # With Linux packages, the Linux signing command also signs the checksums (SHA256SUMS.asc).
    if ($kinds.Contains('linux') -and -not $SkipSigning -and $env:KEYSGATEWAY_SIGN_LINUX_CMD) {
        $checksumArguments = @{ Rids = $linuxRids; PackagesDir = $packagesDir; ArtifactsDir = $ArtifactsDir; LinuxBuild = $LinuxBuild; SignChecksums = $true }
        if ($hosts.Count -gt 0) { $checksumArguments['LinuxBuildHosts'] = $hosts }
        if ($DockerContext) { $checksumArguments['DockerContext'] = $DockerContext }
        & $recheck 'signing SHA256SUMS'
        $global:LASTEXITCODE = 0
        & $linuxPackager @checksumArguments
        if ($LASTEXITCODE -ne 0) { throw "Signing SHA256SUMS failed (exit code $LASTEXITCODE)." }
    }

    if ($unsigned.Count -gt 0) {
        Write-Host "BUILD SUCCEEDED (UNSIGNED): $version; not signed: $($unsigned -join ', ')"
    }
    else {
        Write-Host "BUILD SUCCEEDED: $version"
    }
    foreach ($m in $made) { Write-Host "  $m" }
    foreach ($rid in $licenseChecks.Keys) { Write-Host "  licence checker ${rid}: $($licenseChecks[$rid])" }
}
catch {
    Write-Host "BUILD FAILED: $($_.Exception.Message)"
    if ($transcript) { Stop-Transcript | Out-Null }
    $env:KEYSGATEWAY_SIGNING_BUILD = $savedSigningBuild
    $env:NUGET_PACKAGES = $savedNuGetPackages
    if (Get-Command Stop-KgToolTreeCache -ErrorAction SilentlyContinue) { Stop-KgToolTreeCache }
    exit 1
}
if ($transcript) { Stop-Transcript | Out-Null }
Stop-KgToolTreeCache
$env:KEYSGATEWAY_SIGNING_BUILD = $savedSigningBuild
$env:NUGET_PACKAGES = $savedNuGetPackages
exit 0
