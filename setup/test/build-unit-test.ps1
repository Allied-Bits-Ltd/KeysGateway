#Requires -Version 7.3
<#
.SYNOPSIS
    Unit tests of the build helpers in setup/Common/KgBuild.psm1 that need no publish: the release date, the denied
    files of a stage and the build manifest.
.DESCRIPTION
    - Get-KgReleaseDate: yyyy-MM-dd, the UTC date of the HEAD commit (also on a temporary repository whose commit time
      is late in the evening west of UTC, so that the local and the UTC date differ); outside a git checkout it fails.
    - A release date that is not a real yyyy-MM-dd date is refused by the publish helpers before anything runs, and by
      ReleaseDate.targets (a separate message when no date is given and git cannot provide one).
    - Assert-KgStage refuses a stage that holds a licence key generator library, a certificate with its private key
      or a key file (AlliedBits.LicenseKeyLib.Generation.dll, x.pfx, x.p12, license.key, testsigner.cer), in the stage
      folder or below it; a stage without them gets past that check.
    - Assert-KgNoDeniedFiles (the Linux installer bundle) refuses the same names.
    - Write-KgManifest records the release date (releaseDate, KG_RELEASE_DATE); Assert-KgStage refuses a manifest
      without one.
    Builds nothing; runs on any platform with git and dotnet.
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot '..' 'Common' 'KgBuild.psm1') -Force

$script:failures = [System.Collections.Generic.List[string]]::new()
function Check([string] $Name, [bool] $Condition, [string] $Detail = '') {
    if ($Condition) { Write-Host "  ok   $Name" } else { Write-Host "  FAIL $Name $Detail"; $script:failures.Add($Name) }
}
function Get-Failure([scriptblock] $Block) {
    try { & $Block | Out-Null; return '' } catch { return $_.Exception.Message }
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ('kg-build-unit-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$saved = @{}
foreach ($name in 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_NOSYSTEM', 'GIT_COMMITTER_DATE', 'GIT_AUTHOR_DATE') {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name)
}
try {
    # --- The release date.
    $git = Resolve-KgTool -Name 'git'
    $date = Get-KgReleaseDate
    Check 'the release date has the form yyyy-MM-dd' ($date -match '^\d{4}-\d{2}-\d{2}$') $date
    $seconds = [long] "$(& $git -C (Get-KgRepoRoot) log -1 --format=%ct)".Trim()
    $expected = [DateTimeOffset]::FromUnixTimeSeconds($seconds).UtcDateTime.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    Check 'the release date is the UTC date of the HEAD commit of the checkout' ($date -eq $expected) "$date / $expected"

    # A commit at 23:30 in New York (UTC-5) is on the next day in UTC.
    $env:GIT_CONFIG_GLOBAL = Join-Path $work 'gitconfig'
    $env:GIT_CONFIG_NOSYSTEM = '1'
    Set-Content -LiteralPath $env:GIT_CONFIG_GLOBAL -Value @('[user]', '    name = KeysGateway test', '    email = test@example.invalid', '[init]', '    defaultBranch = main')
    $repo = Join-Path $work 'repo'
    New-Item -ItemType Directory -Path $repo | Out-Null
    & $git -C $repo init -q
    [System.IO.File]::WriteAllText((Join-Path $repo 'file.txt'), 'x')
    & $git -C $repo add -A
    $env:GIT_COMMITTER_DATE = '2026-03-01T23:30:00-05:00'
    $env:GIT_AUTHOR_DATE = '2026-02-27T10:00:00+00:00'
    & $git -C $repo commit -q -m 'late commit'
    if ($LASTEXITCODE -ne 0) { throw 'git commit failed.' }
    $env:GIT_COMMITTER_DATE = $saved['GIT_COMMITTER_DATE']
    $env:GIT_AUTHOR_DATE = $saved['GIT_AUTHOR_DATE']
    $late = Get-KgReleaseDate -RepoRoot $repo
    Check 'the release date is the UTC date of the commit time (not the local date, not the author date)' ($late -eq '2026-03-02') $late

    $notRepo = Join-Path $work 'not-a-repo'
    New-Item -ItemType Directory -Path $notRepo | Out-Null
    $message = Get-Failure { Get-KgReleaseDate -RepoRoot $notRepo }
    Check 'outside a git checkout the release date is an error' ($message -match 'release date') $message

    foreach ($bad in '2026-13-01', '2026-02-30', '26-01-01', '2026-1-1', '') {
        $message = Get-Failure { Invoke-KgPublish -Rid 'win-x64' -Out (Join-Path $work 'never') -Version '1.0.0' -ReleaseDate $bad }
        Check "the server publish refuses the release date '$bad'" ($message -match 'release date' -and -not (Test-Path -LiteralPath (Join-Path $work 'never'))) $message
        $message = Get-Failure { Invoke-KgPublishLicenseCheck -Rid 'win-x64' -Out (Join-Path $work 'never') -Version '1.0.0' -ReleaseDate $bad }
        Check "the licence checker publish refuses the release date '$bad'" ($message -match 'release date' -and -not (Test-Path -LiteralPath (Join-Path $work 'never'))) $message
    }
    # ReleaseDate.targets compiles only a real calendar date (a date such as 2026-13-45 would make BuildInfo throw at
    # run time), and tells a malformed explicit date apart from a missing git. The project lives outside the checkout,
    # so that git cannot give a date there.
    $dotnet = Resolve-KgTool -Name 'dotnet'
    $targetsDir = Join-Path $work 'targets'
    New-Item -ItemType Directory -Path $targetsDir | Out-Null
    Copy-Item -LiteralPath (Join-Path (Get-KgRepoRoot) 'src' 'KeysGateway.Licensing' 'ReleaseDate.targets') -Destination $targetsDir
    [System.IO.File]::WriteAllText((Join-Path $targetsDir 'probe.proj'), @'
<Project>
  <PropertyGroup>
    <Version>3.4.5</Version>
    <IntermediateOutputPath>$(MSBuildThisFileDirectory)obj/</IntermediateOutputPath>
  </PropertyGroup>
  <Import Project="ReleaseDate.targets" />
</Project>
'@)
    function Invoke-ReleaseDateTargets([string] $ReleaseDate) {
        $arguments = @('msbuild', (Join-Path $targetsDir 'probe.proj'), '-t:GenerateBuildInfo', '-nologo', '-v:q', '-nodeReuse:false')
        if ($ReleaseDate) { $arguments += "-p:KeysGatewayReleaseDate=$ReleaseDate" }
        $text = (& $dotnet @arguments 2>&1 | Out-String)
        return [pscustomobject]@{ Code = $LASTEXITCODE; Text = $text }
    }
    $generated = Join-Path $targetsDir 'obj' 'BuildInfo.g.cs'
    foreach ($bad in '2026-13-45', '2026-02-30', '2025-02-29', '0000-01-01', '2026-00-10', '2026-01-00', '26-01-01') {
        $run = Invoke-ReleaseDateTargets $bad
        Check "the release date targets refuse '$bad' as not a valid date" ($run.Code -ne 0 -and $run.Text -match 'is not a valid date' -and -not (Test-Path -LiteralPath $generated)) $run.Text
    }
    $run = Invoke-ReleaseDateTargets ''
    Check 'without a date and without git the release date targets say that git cannot provide it' ($run.Code -ne 0 -and $run.Text -match 'git cannot provide' -and $run.Text -notmatch 'is not a valid date') $run.Text
    $run = Invoke-ReleaseDateTargets '2024-02-29'
    $code = if (Test-Path -LiteralPath $generated) { [System.IO.File]::ReadAllText($generated) } else { '' }
    Check 'the release date targets compile a valid date' ($run.Code -eq 0 -and $code -match 'new global::System\.DateOnly\(2024, 2, 29\)' -and $code -match 'MajorVersion \{ get; \} = 3;') "$($run.Text) $code"

    $message = Get-Failure { Invoke-KgPublishLicenseCheck -Rid 'osx-arm64' -Out (Join-Path $work 'never') -Version '1.0.0' -ReleaseDate '2026-01-01' }
    Check 'the licence checker publish refuses an unknown runtime identifier' ($message -match 'osx-arm64') $message

    # --- Denied files in a stage. The stage has every required file (empty), so Assert-KgStage gets to the denied
    # files; a clean one then fails on a later check (the binaries are not real).
    function New-FakeStage([string] $Path) {
        foreach ($name in 'KeysGateway.Server.exe', 'KeysGateway.Server.dll', 'KeysGateway.Server.runtimeconfig.json', 'KeysGateway.Server.deps.json',
            'LICENSE.md', 'THIRD-PARTY-NOTICES.md', 'build-manifest.json', 'build-manifest.env', 'docs/README.md', 'docs/installation.md',
            'LICENSE-Commercial-Internal-Server.md', 'LICENSE-Commercial-Public-Server.md', 'coreclr.dll', 'AlliedBits.LicenseKeyLib.dll') {
            $file = Join-Path $Path $name
            New-Item -ItemType Directory -Path (Split-Path -Parent $file) -Force | Out-Null
            [System.IO.File]::WriteAllText($file, '')
        }
    }
    $clean = Join-Path $work 'stage-clean'
    New-FakeStage $clean
    $message = Get-Failure { Assert-KgStage -Stage $clean -Rid 'win-x64' -Version '1.0.0' }
    Check 'a stage without denied files (AlliedBits.LicenseKeyLib.dll is allowed) gets past the denied-file check' ($message -ne '' -and $message -notmatch 'denied') $message
    Check 'Assert-KgNoDeniedFiles passes a folder without denied files' ((Get-Failure { Assert-KgNoDeniedFiles -Path $clean -What 'The bundle' -Allow 'build-manifest.env' }) -eq '')

    $cases = [ordered]@{
        'AlliedBits.LicenseKeyLib.Generation.dll' = 'AlliedBits.LicenseKeyLib.Generation*'
        'x.pfx'                                   = '*.pfx'
        'x.p12'                                   = '*.p12'
        'license.key'                             = '*.key'
        'testsigner.cer'                          = 'testsigner*'
        'runtimes/win/lib/AlliedBits.LicenseKeyLib.Generation.dll' = 'AlliedBits.LicenseKeyLib.Generation*'
    }
    $i = 0
    foreach ($name in $cases.Keys) {
        $stage = Join-Path $work "stage-denied-$i"
        $i++
        New-FakeStage $stage
        $file = Join-Path $stage $name
        New-Item -ItemType Directory -Path (Split-Path -Parent $file) -Force | Out-Null
        [System.IO.File]::WriteAllText($file, 'x')
        $message = Get-Failure { Assert-KgStage -Stage $stage -Rid 'win-x64' -Version '1.0.0' }
        Check "Assert-KgStage refuses a stage holding $name" ($message -match 'denied file' -and $message -match [regex]::Escape($cases[$name])) $message
        $message = Get-Failure { Assert-KgNoDeniedFiles -Path $stage -What 'The bundle' -Allow 'build-manifest.env' }
        Check "Assert-KgNoDeniedFiles refuses $name" ($message -match '^The bundle' -and $message -match [regex]::Escape((Split-Path -Leaf $name))) $message
    }
    $message = Get-Failure { Assert-KgNoDeniedFiles -Path $clean -What 'The bundle' }
    Check 'Assert-KgNoDeniedFiles refuses build-manifest.env unless it is allowed' ($message -match 'build-manifest.env') $message
    foreach ($pattern in 'AlliedBits.LicenseKeyLib.Generation*', '*.pfx', '*.p12', '*.key', 'testsigner*') {
        Check "the denied patterns hold $pattern" ((Get-KgDeniedPatterns) -contains $pattern)
    }

    # --- The manifest records the release date.
    $manifestStage = Join-Path $work 'stage-manifest'
    New-Item -ItemType Directory -Path $manifestStage | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $manifestStage 'file.txt'), 'x')
    Write-KgManifest -Stage $manifestStage -Rid 'linux-x64' -Version '1.2.3' -ReleaseDate '2026-12-19'
    $manifest = Get-Content -LiteralPath (Join-Path $manifestStage 'build-manifest.json') -Raw | ConvertFrom-Json
    Check 'the manifest has releaseDate' ($manifest.PSObject.Properties['releaseDate'] -and $manifest.releaseDate -eq '2026-12-19') "$($manifest | ConvertTo-Json -Compress)"
    $envLines = @(Get-Content -LiteralPath (Join-Path $manifestStage 'build-manifest.env'))
    Check 'the manifest .env has KG_RELEASE_DATE' ($envLines -contains 'KG_RELEASE_DATE=2026-12-19') ($envLines -join ' | ')
    $message = Get-Failure { Write-KgManifest -Stage $manifestStage -Rid 'linux-x64' -Version '1.2.3' -ReleaseDate '2026-02-30' }
    Check 'Write-KgManifest refuses a release date that is not a date' ($message -match 'release date') $message

    # Assert-KgStage refuses a manifest without a release date (the binaries of the fake stage fail later checks, so
    # the manifest check is reached only by a stage with a real executable header: here a minimal PE header).
    $realStage = Join-Path $work 'stage-pe'
    New-FakeStage $realStage
    $pe = [byte[]]::new(256)
    $pe[0] = 0x4D; $pe[1] = 0x5A
    [BitConverter]::GetBytes([int] 0x80).CopyTo($pe, 0x3C)
    $pe[0x80] = 0x50; $pe[0x81] = 0x45
    [BitConverter]::GetBytes([uint16] 0x8664).CopyTo($pe, 0x84)
    [System.IO.File]::WriteAllBytes((Join-Path $realStage 'KeysGateway.Server.exe'), $pe)
    $count = @(Get-ChildItem -LiteralPath $realStage -Recurse -File | Where-Object { $_.Name -notlike 'build-manifest.*' }).Count
    $noDate = [ordered]@{ product = 'KeysGateway'; version = '1.0.0'; rid = 'win-x64'; signed = $false; fileCount = $count }
    [System.IO.File]::WriteAllText((Join-Path $realStage 'build-manifest.json'), (ConvertTo-Json $noDate))
    $message = Get-Failure { Assert-KgStage -Stage $realStage -Rid 'win-x64' -Version '1.0.0' }
    Check 'Assert-KgStage refuses a manifest without a release date' ($message -match 'release date') $message
    $noDate['releaseDate'] = '2026-12-19'
    [System.IO.File]::WriteAllText((Join-Path $realStage 'build-manifest.json'), (ConvertTo-Json $noDate))
    $message = Get-Failure { Assert-KgStage -Stage $realStage -Rid 'win-x64' -Version '1.0.0' }
    Check 'with a release date the manifest check passes (the stage then fails on the empty KeysGateway.Server.dll)' ($message -ne '' -and $message -notmatch 'release date|manifest') $message
}
finally {
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:failures.Count -gt 0) {
    Write-Host "Build unit tests FAILED: $($script:failures -join '; ')"
    exit 1
}
Write-Host 'Build unit tests passed.'
exit 0
