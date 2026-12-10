#Requires -Version 7.3
<#
.SYNOPSIS
    Builds the KeysGateway packages: publish, stage, manifest, signing, packaging.
.DESCRIPTION
    For every target runtime identifier the server is published self-contained, the result is staged (symbols,
    configuration files and documentation XML removed, license files added), a build manifest is written, the Windows
    binaries are signed, and the requested packages are made. Outputs are below the artifacts directory:
      publish/<rid>/   the raw dotnet publish output
      stage/<rid>/     the cleaned, signed stage that every package is made from
      packages/        keysgateway-<version>-<rid>.zip|.tar.gz and SHA256SUMS (emptied at the start of each build, so
                       it holds exactly the packages of this run)
      logs/            build-<timestamp>.log
    The version is <Version> in Directory.Build.props.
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
    build for upgrade tests. Release builds never use it.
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
try {
    Import-Module (Join-Path $PSScriptRoot 'Common' 'KgBuild.psm1') -Force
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

    if ($LinuxBuild -notin 'container', 'remote') { throw "Unknown -LinuxBuild '$LinuxBuild'. Use container or remote." }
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

    Write-Host "KeysGateway build $version for $($rids -join ', '); packages: $($kinds -join ', '). Log: $logFile"
    $publishRoot = Join-Path $ArtifactsDir 'publish'
    $stageRoot = Join-Path $ArtifactsDir 'stage'
    $packagesDir = Join-Path $ArtifactsDir 'packages'
    $workRoot = Join-Path $ArtifactsDir 'work'
    New-Item -ItemType Directory -Path $packagesDir -Force | Out-Null
    Get-ChildItem -LiteralPath $packagesDir -Force | Remove-Item -Recurse -Force
    $unsigned = [System.Collections.Generic.List[string]]::new()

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
            Invoke-KgPublish -Rid $rid -Out $publish -Version $version
        }
        New-KgStage -Publish $publish -Stage $stage -Version $version
        $signed = $false
        if ($rid -like 'win-*' -and -not $SkipSigning) {
            $toSign = @(Get-ChildItem -LiteralPath $stage -File | Where-Object { $_.Name -like 'KeysGateway*.dll' -or $_.Name -eq 'KeysGateway.Server.exe' } |
                    ForEach-Object { $_.FullName })
            if ($toSign.Count -eq 0) { throw "No KeysGateway binaries to sign were found in the stage of $rid." }
            $signArguments = @{ Files = $toSign }
            if ($RequireSigning) { $signArguments['Require'] = $true }
            $global:LASTEXITCODE = 0
            $result = @(& $signScript @signArguments)
            if ($LASTEXITCODE -ne 0) { throw "Signing failed for $rid." }
            $signed = [bool] ($result | Select-Object -Last 1)
        }
        if ($rid -like 'win-*' -and -not $signed) { $unsigned.Add($rid) }
        Write-KgManifest -Stage $stage -Rid $rid -Version $version -Signed $signed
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
        $global:LASTEXITCODE = 0
        & $windowsPackager -StageRoot $stageRoot -Rids $windowsRids -Version $version -PackagesDir $packagesDir -ArtifactsDir $ArtifactsDir -InnoSetupPath $iscc
        if ($LASTEXITCODE -ne 0) { throw "The Windows packager failed (exit code $LASTEXITCODE)." }
    }
    if ($kinds.Contains('linux')) {
        $linuxArguments = @{ StageRoot = $stageRoot; Rids = $linuxRids; Version = $version; PackagesDir = $packagesDir; ArtifactsDir = $ArtifactsDir; LinuxBuild = $LinuxBuild }
        if ($hosts.Count -gt 0) { $linuxArguments['LinuxBuildHosts'] = $hosts }
        if ($DockerContext) { $linuxArguments['DockerContext'] = $DockerContext }
        if ($RequireSigning) { $linuxArguments['RequireSigning'] = $true }
        if ($SkipSigning) { $linuxArguments['SkipSigning'] = $true }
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
}
catch {
    Write-Host "BUILD FAILED: $($_.Exception.Message)"
    if ($transcript) { Stop-Transcript | Out-Null }
    exit 1
}
if ($transcript) { Stop-Transcript | Out-Null }
exit 0
