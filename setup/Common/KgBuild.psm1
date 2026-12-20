#Requires -Version 7.3
# Shared build helpers for the KeysGateway packages (see setup/README.md).
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path
$script:ServerProject = Join-Path $script:RepoRoot 'src' 'KeysGateway.Server' 'KeysGateway.Server.csproj'
# The pre-install licence key check that the installers run (not part of the server payload).
$script:LicenseCheckProject = Join-Path $script:RepoRoot 'src' 'KeysGateway.LicenseCheck' 'KeysGateway.LicenseCheck.csproj'

# The runtime identifiers that are built.
$script:AllRids = @('win-x64', 'win-arm64', 'linux-x64', 'linux-arm64')

# Files a package must not contain: symbols, configuration (only the example is shipped), documentation XML, IIS config.
$script:ExcludedPatterns = @('*.pdb', '*.xml', 'web.config')
$script:ExampleConfig = 'appsettings.example.json'
# Key material, secrets and configuration must never be in a stage or a package (the manifest .env is allowed in a stage
# only): among them the licence key generator library (only the tests use it), certificates with their private keys,
# licence key files and the test signing material (testsigner*).
$script:DeniedPatterns = @('*.pem', '*.pfx', '*.p12', '*.key', '*.snk', '*.env', 'appsettings.json', 'AlliedBits.LicenseKeyLib.Generation*', 'testsigner*')
# The public repository; the online user guide of a version is at its release tag v<version>.
$script:RepositoryUrl = 'https://github.com/Allied-Bits-Ltd/KeysGateway'
# The folder of the stage (and of the XCOPY package and the Windows installation) that holds the user guide.
$script:GuideFolder = 'docs'

function Get-KgRepositoryUrl {
    <# .SYNOPSIS The public repository, where the license texts and the user guide are. #>
    return $script:RepositoryUrl
}

function Get-KgGuideUrl {
    <# .SYNOPSIS The online user guide of a version: the folder docs/guide at the release tag v<version> (GitHub shows its README). #>
    param([Parameter(Mandatory)][string] $Version)
    return "$script:RepositoryUrl/tree/v$Version/docs/guide"
}

function Copy-KgGuide {
    <#
    .SYNOPSIS Copies the user guide (docs/guide/*.md and its pictures in docs/guide/images) to a folder, with LF line endings in the pages.
    .DESCRIPTION Links that leave the guide (../../<path>) become links to the repository at the release tag. A link to
    another page of the guide must name a page that exists, and a picture one of docs/guide/images; any other relative link fails the build.
    #>
    param(
        [Parameter(Mandatory)][string] $Destination,
        [Parameter(Mandatory)][string] $Version
    )
    $source = Join-Path $script:RepoRoot 'docs' 'guide'
    $pages = @(Get-ChildItem -LiteralPath $source -File -Filter '*.md')
    if ($pages.Count -eq 0) { throw "The user guide in '$source' has no pages." }
    $names = @($pages | ForEach-Object Name)
    $base = "$script:RepositoryUrl/blob/v$Version/"
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    foreach ($page in $pages) {
        $text = [System.IO.File]::ReadAllText($page.FullName).Replace("`r`n", "`n").Replace('](../../', "]($base")
        foreach ($match in [regex]::Matches($text, '\]\(([^)\s]+)\)')) {
            $target = $match.Groups[1].Value
            if ($target -match '^(https?|mailto):' -or $target.StartsWith('#')) { continue }
            $file = ($target -split '#', 2)[0]
            if ($file -match '^images/[A-Za-z0-9._-]+$' -and (Test-Path -LiteralPath (Join-Path $source $file) -PathType Leaf)) { continue }
            if ($names -notcontains $file) { throw "$($page.Name) links to '$target', which is not a page of the guide." }
        }
        [System.IO.File]::WriteAllText((Join-Path $Destination $page.Name), $text, $utf8)
    }
    $pictures = Join-Path $source 'images'
    if (Test-Path -LiteralPath $pictures -PathType Container) {
        New-Item -ItemType Directory -Path (Join-Path $Destination 'images') -Force | Out-Null
        Copy-Item -Path (Join-Path $pictures '*.png') -Destination (Join-Path $Destination 'images') -Force
    }
}

function Get-KgDeniedPatterns {
    <# .SYNOPSIS File name patterns that must not occur in a stage or package. #>
    return , $script:DeniedPatterns
}

function Find-KgDeniedPattern {
    <# .SYNOPSIS The denied pattern (Get-KgDeniedPatterns) that a file name matches, or $null. #>
    param([Parameter(Mandatory)][string] $Name)
    foreach ($pattern in $script:DeniedPatterns) {
        if ($Name -like $pattern) { return $pattern }
    }
    return $null
}

function Assert-KgNoDeniedFiles {
    <#
    .SYNOPSIS
        Throws when a folder, or any folder below it, holds a file whose name matches a denied pattern
        (Get-KgDeniedPatterns); the message starts with What. Names in Allow are not refused.
    #>
    param(
        [Parameter(Mandatory)][string] $Path,
        [Parameter(Mandatory)][string] $What,
        [string[]] $Allow = @()
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { throw "$What '$Path' does not exist." }
    foreach ($file in @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force)) {
        if ($Allow -contains $file.Name) { continue }
        $pattern = Find-KgDeniedPattern -Name $file.Name
        if ($pattern) { throw "$What contains the denied file $($file.FullName) (matches $pattern)." }
    }
}

function Get-KgRepoRoot {
    <# .SYNOPSIS The repository root (the directory that holds Directory.Build.props). #>
    return $script:RepoRoot
}

function Get-KgRids {
    <# .SYNOPSIS All supported runtime identifiers. #>
    return , $script:AllRids
}

function Test-KgWindowsRid {
    param([Parameter(Mandatory)][string] $Rid)
    return $Rid.StartsWith('win-', [StringComparison]::Ordinal)
}

function Get-KgVersion {
    <# .SYNOPSIS The product version: <Version> in Directory.Build.props, the only source of the version. #>
    $props = Join-Path $script:RepoRoot 'Directory.Build.props'
    [xml] $xml = Get-Content -LiteralPath $props -Raw
    $node = $xml.SelectSingleNode('/Project/PropertyGroup/Version')
    if ($null -eq $node -or [string]::IsNullOrWhiteSpace($node.InnerText)) {
        throw "No <Version> in $props."
    }
    $version = $node.InnerText.Trim()
    Assert-KgVersionText $version
    return $version
}

function Assert-KgVersionText {
    param([Parameter(Mandatory)][string] $Version)
    if ($Version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z][0-9A-Za-z.-]*)?$') {
        throw "'$Version' is not a version of the form major.minor.patch[-suffix]."
    }
}

function Assert-KgReleaseDateText {
    <# .SYNOPSIS Throws unless the text is a real date of the form yyyy-MM-dd. #>
    param([AllowEmptyString()][string] $ReleaseDate)
    $parsed = [DateTime]::MinValue
    if ($ReleaseDate -notmatch '^\d{4}-\d{2}-\d{2}$' -or
        -not [DateTime]::TryParseExact($ReleaseDate, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref] $parsed)) {
        throw "'$ReleaseDate' is not a release date of the form yyyy-MM-dd."
    }
}

function Get-KgReleaseDate {
    <#
    .SYNOPSIS
        The release date of a build: the UTC date (yyyy-MM-dd) of the commit time of HEAD in the checkout, the same rule
        as src/KeysGateway.Licensing/ReleaseDate.targets. build.ps1 computes it once and passes it to every publish
        (-p:KeysGatewayReleaseDate), so that the server and the licence checker of a build carry the same date.
        Throws when git or the commit is not available. In a signing build git is checked like every program the build
        runs (Resolve-KgTool).
    #>
    param([string] $RepoRoot = $script:RepoRoot)
    $git = Resolve-KgTool -Name 'git' -Optional -What 'git'
    if (-not $git) { throw 'The release date is the date of the HEAD commit, and git was not found.' }
    $text = "$(& $git -C $RepoRoot log -1 --format=%ct 2>$null)".Trim()
    if ($LASTEXITCODE -ne 0 -or $text -notmatch '^\d+$') {
        throw "The release date is the date of the HEAD commit, and git cannot read it in $RepoRoot (build from a git checkout)."
    }
    $date = [DateTimeOffset]::FromUnixTimeSeconds([long] $text).UtcDateTime.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    Assert-KgReleaseDateText $date
    return $date
}

function Invoke-KgNative {
    <# .SYNOPSIS Runs a native command, shows its output (and so records it in the transcript), throws on a non-zero exit code. #>
    param(
        [Parameter(Mandatory)][string] $File,
        [string[]] $Arguments = @(),
        [string] $WorkingDirectory
    )
    $location = $null
    if ($WorkingDirectory) { $location = Get-Location; Set-Location -LiteralPath $WorkingDirectory }
    try {
        Write-Host "> $File $($Arguments -join ' ')"
        & $File @Arguments 2>&1 | ForEach-Object { Write-Host "$_" }
        $code = $LASTEXITCODE
    }
    finally {
        if ($location) { Set-Location -LiteralPath $location.Path }
    }
    if ($code -ne 0) {
        throw "'$File $($Arguments -join ' ')' failed with exit code $code."
    }
}

function Invoke-KgPublish {
    <# .SYNOPSIS Publishes the server for one runtime identifier: self-contained, not single-file, not trimmed, Release, no symbols. #>
    param(
        [Parameter(Mandatory)][string] $Rid,
        [Parameter(Mandatory)][string] $Out,
        [string] $Version,
        # The release date (yyyy-MM-dd, Get-KgReleaseDate) compiled into the licence check.
        [Parameter(Mandatory)][AllowEmptyString()][string] $ReleaseDate
    )
    if ($script:AllRids -notcontains $Rid) { throw "Unknown runtime identifier '$Rid'." }
    Assert-KgReleaseDateText $ReleaseDate
    if (Test-Path -LiteralPath $Out) { Remove-Item -LiteralPath $Out -Recurse -Force }
    $arguments = @(
        'publish', $script:ServerProject, '-c', 'Release', '-r', $Rid, '--self-contained', 'true',
        '-o', $Out, '-p:PublishSingleFile=false', '-p:PublishTrimmed=false',
        '-p:DebugType=None', '-p:DebugSymbols=false', '-p:TreatWarningsAsErrors=true', '-p:RestoreLockedMode=true', '-nologo',
        # No response files: neither MSBuild.rsp next to MSBuild nor a Directory.Build.rsp (the repository's own is empty).
        '-noAutoResponse', "-p:KeysGatewayReleaseDate=$ReleaseDate"
    )
    if ($Version) {
        $numeric = ($Version -split '-')[0]
        $arguments += @("-p:Version=$Version", "-p:FileVersion=$numeric", "-p:AssemblyVersion=$numeric")
    }
    Invoke-KgNative -File (Resolve-KgTool -Name 'dotnet') -Arguments $arguments -WorkingDirectory $script:RepoRoot
}

function Invoke-KgPublishLicenseCheck {
    <#
    .SYNOPSIS
        Publishes the licence checker (KeysGateway.LicenseCheck) for one runtime identifier into Out: one self-contained,
        trimmed executable, Release, no symbols, with the version and the release date of the server build it is
        packaged with (the checker compares a key with them). Returns the path of the executable
        (KeysGateway.LicenseCheck.exe on Windows, KeysGateway.LicenseCheck on Linux) and reports its size.
    .NOTES
        Trimmed, decided once (December 2026): the trimmed publish reports no trim warning (IL2xxx/IL3xxx) and gives the
        same answers as the untrimmed one, at 13 MB instead of 74 MB on win-x64 and 17 MB instead of 74 MB on linux-x64.
        PublishTrimmed (like PublishSingleFile and SelfContained) is set in KeysGateway.LicenseCheck.csproj, not passed
        here: as a global property it would reach KeysGateway.Licensing too, add Microsoft.NET.ILLink.Tasks to its
        package references and break the locked restore of its lock file, which the server build shares. A trim warning
        fails the publish (TreatWarningsAsErrors); there is no untrimmed fallback.
    #>
    param(
        [Parameter(Mandatory)][string] $Rid,
        [Parameter(Mandatory)][string] $Out,
        [Parameter(Mandatory)][string] $Version,
        [Parameter(Mandatory)][AllowEmptyString()][string] $ReleaseDate
    )
    if ($script:AllRids -notcontains $Rid) { throw "Unknown runtime identifier '$Rid'." }
    Assert-KgReleaseDateText $ReleaseDate
    Assert-KgVersionText $Version
    if (Test-Path -LiteralPath $Out) { Remove-Item -LiteralPath $Out -Recurse -Force }
    $numeric = ($Version -split '-')[0]
    $arguments = @(
        'publish', $script:LicenseCheckProject, '-c', 'Release', '-r', $Rid, '--self-contained', 'true', '-o', $Out,
        '-p:DebugType=None', '-p:DebugSymbols=false', '-p:TreatWarningsAsErrors=true', '-p:RestoreLockedMode=true', '-nologo',
        '-noAutoResponse', "-p:KeysGatewayReleaseDate=$ReleaseDate",
        "-p:Version=$Version", "-p:FileVersion=$numeric", "-p:AssemblyVersion=$numeric"
    )
    Invoke-KgNative -File (Resolve-KgTool -Name 'dotnet') -Arguments $arguments -WorkingDirectory $script:RepoRoot
    $name = if (Test-KgWindowsRid $Rid) { 'KeysGateway.LicenseCheck.exe' } else { 'KeysGateway.LicenseCheck' }
    $executable = Join-Path $Out $name
    if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) { throw "The licence checker publish for $Rid did not write $name." }
    # One file: anything else in the output is documentation XML, which is not shipped.
    $other = @(Get-ChildItem -LiteralPath $Out -Recurse -File | Where-Object { $_.Name -ne $name -and $_.Extension -ne '.xml' })
    if ($other.Count -gt 0) { throw "The licence checker for $Rid is not a single file; the publish also wrote $($other[0].Name)." }
    Assert-KgNoDeniedFiles -Path $Out -What "The licence checker publish for $Rid"
    $machine = Get-KgBinaryMachine $executable
    $expected = $Rid.Split('-')[1]
    if ($machine -ne $expected) { throw "$name for $Rid is for '$machine', expected '$expected'." }
    $size = (Get-Item -LiteralPath $executable).Length
    Write-Host ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'Licence checker for {0}: {1} ({2:N1} MB, {3} bytes, trimmed)', $Rid, $executable, ($size / 1MB), $size))
    return $executable
}

# The texts of the two commercial licenses (repository root); every package carries them next to LICENSE.md.
$script:CommercialLicenseFiles = @('LICENSE-Commercial-Internal-Server.md', 'LICENSE-Commercial-Public-Server.md')

function ConvertTo-KgLicenseText {
    <# .SYNOPSIS Plain text of a Markdown license for a license page or a terminal: headings, emphasis, code marks and link brackets removed. #>
    param([Parameter(Mandatory)][string] $Markdown)
    $lines = foreach ($line in ($Markdown -split "`r?`n")) {
        $text = $line
        if ($text -match '^\s*-{3,}\s*$') { $text = '-' * 72 }
        $text = $text -replace '^#{1,6}\s+', ''
        $text = $text -replace '\*\*([^*]+)\*\*', '$1'
        $text = $text -replace '(?<![\w*])\*([^*\s][^*]*)\*(?![\w*])', '$1'
        $text = $text -replace '`([^`]+)`', '$1'
        $text = $text -replace '<(https?://[^>]+)>', '$1'
        $text = $text -replace '\[([^\]]+)\]\((https?://[^)]+)\)', '$1 ($2)'
        $text
    }
    return ($lines -join "`n").TrimEnd() + "`n"
}

function Export-KgLicenseTexts {
    <#
    .SYNOPSIS Writes the four license texts that an installer offers, one plain-text file each.
    .DESCRIPTION The files are named after the license type that the installers use (/LICENSE= of the Windows installer,
    --license of install.sh): noncommercial.txt (PolyForm Noncommercial License 1.0.0), trial.txt (PolyForm Free Trial
    License 1.0.0), internal.txt (Internal Server license) and public.txt (Public Server license). The two PolyForm
    texts are cut out of LICENSE.md, each with the copyright and the required notice that precede them there; a
    LICENSE.md that does not have them fails the build. -Windows writes UTF-8 with a BOM and CRLF (Inno Setup's license
    page), otherwise UTF-8 without a BOM and LF. Returns the four file names.
    #>
    param(
        [Parameter(Mandatory)][string] $Destination,
        [switch] $Windows
    )
    $markdown = [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot 'LICENSE.md')).Replace("`r`n", "`n")
    $notice = @($markdown -split "`n" | Where-Object { $_ -match '^(Copyright \(c\)|Required Notice:)' })
    if ($notice.Count -ne 2) { throw 'LICENSE.md must hold one "Copyright (c)" line and one "Required Notice:" line before the licenses.' }
    $texts = [ordered]@{}
    foreach ($entry in @(
            @{ Id = 'noncommercial'; Heading = 'PolyForm Noncommercial License 1.0.0' },
            @{ Id = 'trial'; Heading = 'PolyForm Free Trial License 1.0.0' })) {
        $pattern = '(?ms)^# ' + [regex]::Escape($entry.Heading) + '\s*$.*?(?=^---\s*$|\z)'
        $match = [regex]::Match($markdown, $pattern)
        if (-not $match.Success) { throw "LICENSE.md has no section '# $($entry.Heading)'." }
        $texts[$entry.Id] = $notice[0] + "`n" + $notice[1] + "`n`n---`n`n" + $match.Value.TrimEnd() + "`n"
    }
    $texts['internal'] = [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot $script:CommercialLicenseFiles[0]))
    $texts['public'] = [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot $script:CommercialLicenseFiles[1]))
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    $encoding = [System.Text.UTF8Encoding]::new([bool] $Windows)
    foreach ($id in $texts.Keys) {
        $plain = ConvertTo-KgLicenseText $texts[$id]
        if ($Windows) { $plain = $plain.Replace("`n", "`r`n") }
        [System.IO.File]::WriteAllText((Join-Path $Destination "$id.txt"), $plain, $encoding)
    }
    return @($texts.Keys | ForEach-Object { "$_.txt" })
}

function New-KgStage {
    <# .SYNOPSIS Builds the stage directory from a publish directory: removes the excluded files, adds the license files and the user guide (docs). #>
    param(
        [Parameter(Mandatory)][string] $Publish,
        [Parameter(Mandatory)][string] $Stage,
        [Parameter(Mandatory)][string] $Version
    )
    if (-not (Test-Path -LiteralPath $Publish)) { throw "The publish directory '$Publish' does not exist." }
    if (Test-Path -LiteralPath $Stage) { Remove-Item -LiteralPath $Stage -Recurse -Force }
    New-Item -ItemType Directory -Path $Stage -Force | Out-Null
    Copy-Item -Path (Join-Path $Publish '*') -Destination $Stage -Recurse -Force
    Get-ChildItem -LiteralPath $Stage -Recurse -File | Where-Object {
        $name = $_.Name
        ($script:ExcludedPatterns | Where-Object { $name -like $_ }) -or
        ($name -like 'appsettings*.json' -and $name -ne $script:ExampleConfig)
    } | Remove-Item -Force
    foreach ($file in @('LICENSE.md') + $script:CommercialLicenseFiles + 'THIRD-PARTY-NOTICES.md') {
        Copy-Item -LiteralPath (Join-Path $script:RepoRoot $file) -Destination $Stage -Force
    }
    Copy-KgGuide -Destination (Join-Path $Stage $script:GuideFolder) -Version $Version
}

function Get-KgGitState {
    $commit = 'unknown'
    $dirty = $false
    $git = Resolve-KgTool -Name 'git' -Optional
    if ($git) {
        $head = & $git -C $script:RepoRoot rev-parse HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and $head) {
            $commit = "$head".Trim()
            $status = & $git -C $script:RepoRoot status --porcelain 2>$null
            $dirty = [bool] $status
        }
    }
    return [pscustomobject]@{ Commit = $commit; Dirty = $dirty }
}

function Test-KgSigningBuild {
    <#
    .SYNOPSIS
        Whether this process belongs to a build that signs: build.ps1 sets KEYSGATEWAY_SIGNING_BUILD=1 for such a run
        (and the Linux packager when it signs). Every program the build then runs by name is checked (Resolve-KgTool).
    #>
    return $env:KEYSGATEWAY_SIGNING_BUILD -eq '1'
}

function Resolve-KgTool {
    <#
    .SYNOPSIS
        The full path of an external program, to be run by that path: a full path as given, or the first program of
        that name on PATH (Get-Command -CommandType Application).
    .DESCRIPTION
        With -Trusted, and always in a signing build (Test-KgSigningBuild), the program is refused when other local
        accounts can change it or a folder above it (Assert-KgTrustedTool): it runs while the signing key is available.
        Throws when the program is not found, or returns $null with -Optional.
    #>
    param(
        [Parameter(Mandatory)][string] $Name,
        [switch] $Trusted,
        [switch] $Optional,
        [string] $What
    )
    if (-not $What) { $What = "The program '$Name'" }
    if ([System.IO.Path]::IsPathRooted($Name)) {
        if (-not (Test-Path -LiteralPath $Name -PathType Leaf)) {
            if ($Optional) { return $null }
            throw "$What was not found: '$Name' does not exist."
        }
        $path = (Resolve-Path -LiteralPath $Name).Path
    }
    else {
        $command = Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $command) {
            if ($Optional) { return $null }
            throw "$What was not found on PATH."
        }
        $path = $command.Source
    }
    if ($Trusted -or (Test-KgSigningBuild)) { Assert-KgTrustedTool -Path $path -What $What }
    return $path
}

function Get-KgUnsafePathFolders {
    <#
    .SYNOPSIS
        The PATH folders from which another local account could have a program run by name: one object per folder
        (Folder, Reasons). A folder counts when Get-KgBroadWriteAccess reports it, when it is not a full path (it is
        then searched relative to the current folder), when it is a drive root, or when it does not exist and could be
        created by another account (its nearest existing folder is a drive root or is itself open). Windows only;
        elsewhere the result is empty.
    #>
    param([AllowEmptyString()][string] $PathValue = $env:PATH)
    $result = [System.Collections.Generic.List[object]]::new()
    if (-not $IsWindows -or -not $PathValue) { return @() }
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $PathValue.Split(';')) {
        $folder = $entry.Trim().Trim('"')
        if (-not $folder) { continue }
        $key = if ($folder.Length -gt 3) { $folder.TrimEnd('\', '/') } else { $folder }
        if (-not $seen.Add($key)) { continue }
        $reasons = @(Get-KgUnsafeFolderReasons -Folder $folder)
        if ($reasons.Count -gt 0) { $result.Add([pscustomobject]@{ Folder = $folder; Reasons = $reasons }) }
    }
    return @($result)
}

function Get-KgUnsafeFolderReasons {
    <#
    .SYNOPSIS
        Why another local account could put a program into a folder that is searched for programs (a PATH folder, a
        Docker CLI plug-in folder); empty when none. The folder counts when Get-KgBroadWriteAccess reports it, when it
        is not a full path, when it is a drive root, or when it does not exist and could be created by another account
        (its nearest existing folder is a drive root or is itself open). Windows only.
        With -UpwardSearch (the checkout and the artifacts folder) the rights that let another account add a file to a
        folder above it count too (Get-KgBroadWriteAccess).
    #>
    param(
        [Parameter(Mandatory)][string] $Folder,
        [switch] $UpwardSearch
    )
    if (-not [System.IO.Path]::IsPathFullyQualified($Folder)) {
        return @('not a full path, so it is searched relative to the current folder')
    }
    if (-not (Split-Path -Parent $Folder)) { return @('a drive root') }
    # An existing item (a file of that name too: whoever may delete it could put a folder in its place).
    if (Test-Path -LiteralPath $Folder) {
        try { return @(Get-KgBroadWriteAccess -Path $Folder -UpwardSearch:$UpwardSearch) }
        catch { return @("its rights cannot be read ($($_.Exception.Message))") }
    }
    $existing = Split-Path -Parent $Folder
    while ($existing -and -not (Test-Path -LiteralPath $existing -PathType Container)) { $existing = Split-Path -Parent $existing }
    if (-not $existing -or -not (Split-Path -Parent $existing)) {
        return @('it does not exist, and any account can create it')
    }
    try { return @(Get-KgBroadWriteAccess -Path $existing -UpwardSearch:$UpwardSearch | ForEach-Object { "it does not exist, and $_" }) }
    catch { return @("it does not exist, and the rights of $existing cannot be read ($($_.Exception.Message))") }
}

function Get-KgDockerPluginFolders {
    <#
    .SYNOPSIS
        The folders in which the Docker CLI on Windows looks for CLI plug-ins (docker-<name>.exe, such as
        docker-buildx.exe, which 'docker build' runs): the folders listed in cliPluginsExtraDirs of its config.json,
        <config folder>\cli-plugins (DOCKER_CONFIG, else %USERPROFILE%\.docker), %ProgramData%\Docker\cli-plugins
        (searched by Docker CLI 29.1.5 and earlier) and %ProgramFiles%\Docker\cli-plugins. Empty elsewhere than on
        Windows. A config.json that cannot be read is an error.
    #>
    param(
        [string] $ConfigFolder = $(if ($env:DOCKER_CONFIG) { $env:DOCKER_CONFIG } else { Join-Path ([Environment]::GetFolderPath('UserProfile')) '.docker' }),
        [string] $ProgramData = $env:ProgramData,
        [string] $ProgramFiles = $env:ProgramFiles
    )
    if (-not $IsWindows) { return @() }
    $folders = [System.Collections.Generic.List[string]]::new()
    $configFile = Join-Path $ConfigFolder 'config.json'
    if (Test-Path -LiteralPath $configFile -PathType Leaf) {
        try { $config = Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json }
        catch { throw "The Docker configuration $configFile cannot be read, so its CLI plug-in folders (cliPluginsExtraDirs) cannot be checked: $($_.Exception.Message)" }
        if ($config -and $config.PSObject.Properties['cliPluginsExtraDirs']) {
            foreach ($extra in @($config.cliPluginsExtraDirs)) { if ("$extra") { $folders.Add("$extra") } }
        }
    }
    $folders.Add((Join-Path $ConfigFolder 'cli-plugins'))
    foreach ($base in $ProgramData, $ProgramFiles) {
        if ($base) { $folders.Add((Join-Path $base 'Docker' 'cli-plugins')) }
    }
    return @($folders)
}

function Assert-KgSafeDockerPlugins {
    <#
    .SYNOPSIS
        Throws, listing the folders and what to do, when another local account could put a Docker CLI plug-in into a
        folder that the Docker CLI searches (Get-KgDockerPluginFolders): every docker command a signing build runs
        would load it. Each folder must exist and be writable only by SYSTEM, Administrators, TrustedInstaller and
        the build account, or not exist under a folder that other accounts cannot write to.
        The Docker configuration folder (DOCKER_CONFIG, else %USERPROFILE%\.docker) and its config.json are checked
        the same way: whoever can change config.json can add a plug-in folder (cliPluginsExtraDirs) or a credential
        helper (a program that docker runs) after this check.
    #>
    param(
        [string] $ConfigFolder = $(if ($env:DOCKER_CONFIG) { $env:DOCKER_CONFIG } else { Join-Path ([Environment]::GetFolderPath('UserProfile')) '.docker' }),
        [string[]] $Folders = @(Get-KgDockerPluginFolders -ConfigFolder $ConfigFolder)
    )
    $lines = [System.Collections.Generic.List[string]]::new()
    $missing = [System.Collections.Generic.List[string]]::new()
    $configFile = Join-Path $ConfigFolder 'config.json'
    $configReasons = @(Get-KgUnsafeFolderReasons -Folder $ConfigFolder)
    if (Test-Path -LiteralPath $configFile) {
        try { $configReasons += @(Get-KgBroadWriteAccess -Path $configFile) }
        catch { $configReasons += "its rights cannot be read ($($_.Exception.Message))" }
    }
    if ($configReasons.Count -gt 0) {
        $lines.Add("  ${ConfigFolder} (the Docker configuration, with config.json): $(@($configReasons | Select-Object -Unique) -join '; ')")
    }
    foreach ($folder in $Folders) {
        $reasons = @(Get-KgUnsafeFolderReasons -Folder $folder)
        if ($reasons.Count -eq 0) { continue }
        $lines.Add("  ${folder}: $($reasons -join '; ')")
        if (-not (Test-Path -LiteralPath $folder)) { $missing.Add($folder) }
    }
    if ($lines.Count -eq 0) { return }
    $fix = 'Create each missing folder already locked as an administrator, and restrict the rights of the others, as described in setup/README.md (Protect the signing machine)'
    if ($missing.Count -gt 0) {
        $fix += ", for example in an elevated console:`n" + (@($missing | ForEach-Object {
                    # Created with its permissions (owner Administrators; SYSTEM and Administrators full control, Users
                    # read and execute, nothing inherited), so that nobody else can add a file to it in the meantime.
                    "  & { `$ErrorActionPreference = 'Stop'; `$s = [System.Security.AccessControl.DirectorySecurity]::new(); `$s.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'); [System.IO.FileSystemAclExtensions]::Create([System.IO.DirectoryInfo] '$_', `$s) }"
                }) -join "`n")
    }
    throw ("A signing build runs the Docker CLI, which reads its configuration and loads CLI plug-ins (such as docker-buildx.exe) from these folders, and other local accounts can put files into them or change them:`n" +
        ($lines -join "`n") + "`n" + $fix + '.')
}

function Assert-KgSafeBuildFolders {
    <#
    .SYNOPSIS
        Throws, listing the folders and what to do, when another local account could change what a signing build
        compiles or signs: the checkout (sources, the staged files under it) and the artifacts folder (the packages
        before and after signing). Each folder must be writable only by SYSTEM, Administrators, TrustedInstaller and
        the build account (Get-KgUnsafeFolderReasons); a missing one must not be creatable by other accounts.
        The folders above them count with the right to create files as well (-UpwardSearch): MSBuild, NuGet and the
        dotnet host read files from every folder above the project (Directory.Build.targets, Directory.Build.rsp,
        NuGet.Config, global.json, .globalconfig).
        Everything below each of TreeFolders (the checkout and the artifacts folder) is checked too, files included
        (Get-KgTreeWriteAccess -IncludeFiles): every item must be owned by SYSTEM, Administrators, TrustedInstaller or
        the build account, and no access entry may let another account change it. An account that created
        artifacts\stage or changed .git\config before the folders were locked keeps its ownership through a later
        "icacls /inheritance:r" and "/reset /T", and could swap a staged file or set core.fsmonitor (a program that
        git runs). A tree folder inside another one is walked once.
    #>
    param(
        [Parameter(Mandatory)][string[]] $Folders,
        [string[]] $TreeFolders = @()
    )
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($folder in $Folders) {
        $reasons = @(Get-KgUnsafeFolderReasons -Folder $folder -UpwardSearch)
        if ($reasons.Count -gt 0) { $lines.Add("  ${folder}: $($reasons -join '; ')") }
    }
    $walked = [System.Collections.Generic.List[string]]::new()
    foreach ($tree in @($TreeFolders | Where-Object { $_ } | ForEach-Object { [System.IO.Path]::GetFullPath($_).TrimEnd('\', '/') } | Sort-Object Length)) {
        if (-not (Test-Path -LiteralPath $tree -PathType Container)) { continue }
        if (@($walked | Where-Object { $tree.Equals($_, [StringComparison]::OrdinalIgnoreCase) -or $tree.StartsWith($_ + [System.IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) { continue }
        $walked.Add($tree)
        $reasons = @(try { Get-KgTreeWriteAccess -Folder $tree -IncludeFiles } catch { "the rights of an item in it cannot be read ($($_.Exception.Message))" })
        if ($reasons.Count -gt 0) { $lines.Add("  ${tree} (the files and folders in it): $($reasons -join '; ')") }
    }
    if ($lines.Count -eq 0) { return }
    throw ("A signing build compiles and signs files in these folders, and other local accounts can change files in them:`n" +
        ($lines -join "`n") + "`n" +
        'Build from a checkout and into an artifacts folder that only administrators and the build account can write to, and in which every file and folder belongs to the build account or the Administrators (or delete and recreate the items of other owners), as described in setup/README.md (Protect the signing machine).')
}

function Assert-KgSafePath {
    <#
    .SYNOPSIS
        Throws, listing the folders and what to do, when another local account could put a program into a PATH folder
        (Get-KgUnsafePathFolders). A signing build runs programs by name while the signing key is available: the
        Windows signing command calls signtool, a Linux signing script gpg.
    #>
    param([AllowEmptyString()][string] $PathValue = $env:PATH)
    $unsafe = @(Get-KgUnsafePathFolders -PathValue $PathValue)
    if ($unsafe.Count -eq 0) { return }
    $lines = @($unsafe | ForEach-Object { "  $($_.Folder): $($_.Reasons -join '; ')" })
    $open = @($unsafe | ForEach-Object { $_.Folder })
    $kept = @($PathValue.Split(';') | Where-Object { $_.Trim() -and ($open -notcontains $_.Trim().Trim('"')) })
    throw ("A signing build runs programs found on PATH, and other local accounts can put programs into these PATH folders:`n" +
        ($lines -join "`n") + "`n" +
        "Remove them from PATH for the build, for example in the build's console:`n" +
        "  `$env:PATH = '$($kept -join ';')'`n" +
        'or restrict their rights as described in setup/README.md (Protect the signing machine).')
}

function Invoke-KgSigningCommand {
    <#
    .SYNOPSIS
        Runs a signing command (a full path, checked with Assert-KgTrustedTool) in its own folder, with
        NoDefaultCurrentDirectoryInExePath=1 so that cmd.exe does not look for the programs it calls (signtool) in the
        current folder first. Arguments must be full paths. A .ps1 runs in a new pwsh. Returns the command's output
        lines (standard output, then standard error); $LASTEXITCODE is its exit code.
    .NOTES
        The process is started directly: PowerShell removes NoDefaultCurrentDirectoryInExePath from the environment of
        the programs it starts itself.
    #>
    param(
        [Parameter(Mandatory)][string] $Command,
        [string[]] $Arguments = @()
    )
    $info = [System.Diagnostics.ProcessStartInfo]::new()
    if ([System.IO.Path]::GetExtension($Command) -eq '.ps1') {
        $info.FileName = Join-Path $PSHOME $(if ($IsWindows) { 'pwsh.exe' } else { 'pwsh' })
        foreach ($argument in @('-NoProfile', '-NonInteractive', '-File', $Command)) { $info.ArgumentList.Add($argument) }
    }
    else {
        $info.FileName = $Command
    }
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    $info.WorkingDirectory = Split-Path -Parent $Command
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.Environment['NoDefaultCurrentDirectoryInExePath'] = '1'
    $process = [System.Diagnostics.Process]::Start($info)
    try {
        $errorText = $process.StandardError.ReadToEndAsync()
        $outputText = $process.StandardOutput.ReadToEnd()
        $process.WaitForExit()
        $global:LASTEXITCODE = $process.ExitCode
        return @(($outputText + $errorText.GetAwaiter().GetResult()) -split '\r?\n' | Where-Object { $_ })
    }
    finally { $process.Dispose() }
}

function Get-KgPeSigningCommand {
    <#
    .SYNOPSIS
        The Windows signing command, or $null when none is configured: KEYSGATEWAY_SIGN_PE_CMD, else
        C:\Tools\sign_pe.cmd when it exists. A KEYSGATEWAY_SIGN_PE_CMD that names a missing file is an error (a typing
        mistake must not silently give unsigned files); only the default may be absent.
    #>
    $command = $env:KEYSGATEWAY_SIGN_PE_CMD
    if (-not [string]::IsNullOrWhiteSpace($command)) {
        if (-not (Test-Path -LiteralPath $command -PathType Leaf)) { throw "KEYSGATEWAY_SIGN_PE_CMD names '$command', which does not exist." }
        return (Resolve-Path -LiteralPath $command).Path
    }
    $command = 'C:\Tools\sign_pe.cmd'
    if (-not $IsWindows -or -not (Test-Path -LiteralPath $command -PathType Leaf)) { return $null }
    return $command
}

function Get-KgLinuxSigningCommand {
    <#
    .SYNOPSIS
        The Linux signing command named by KEYSGATEWAY_SIGN_LINUX_CMD (a path, or a name found on PATH) as a full path,
        refused when other local accounts can change it; $null when the variable is not set.
    #>
    $command = $env:KEYSGATEWAY_SIGN_LINUX_CMD
    if ([string]::IsNullOrWhiteSpace($command)) { return $null }
    return Resolve-KgTool -Name $command -Trusted -What 'The Linux signing command (KEYSGATEWAY_SIGN_LINUX_CMD)'
}

# Ignored files at the repository root that MSBuild, NuGet or the dotnet host read; and the same names in the folders
# above the repository, which MSBuild (Directory.Build.*, Directory.Build.rsp) and NuGet (nuget.config) search too.
# The .NET SDK passes every .globalconfig in the project's folder and the folders above it to the compiler
# (GlobalAnalyzerConfigFiles in Microsoft.Managed.Core.targets), and nothing in the repository stops that search.
$script:BuildInputPatterns = @('*.user', 'Directory.Build.*', 'Directory.Packages.*', 'Directory.Solution.*', '*.props', '*.targets', '*.rsp',
    'nuget.config', 'global.json', '.globalconfig')
$script:AncestorBuildInputs = @('Directory.Build.props', 'Directory.Build.targets', 'Directory.Build.rsp', 'Directory.Packages.props',
    'Directory.Solution.props', 'Directory.Solution.targets', 'nuget.config', 'global.json', '.globalconfig')

function Clear-KgBuildOutputs {
    <#
    .SYNOPSIS
        Deletes every bin and obj folder under src/ and tests/, so that a signed build imports nothing an earlier build
        (or anyone else) left there (obj/*.props and obj/*.targets are imported by MSBuild). A bin or obj folder that
        holds tracked files is an error.
    #>
    param([string] $RepoRoot = $script:RepoRoot)
    $git = Resolve-KgTool -Name 'git' -What 'git'
    $tracked = @(& $git -C $RepoRoot ls-files -- src tests 2>$null | Where-Object { "/$_/" -match '/(bin|obj)/' })
    if ($LASTEXITCODE -ne 0) { throw "'git ls-files' failed in $RepoRoot." }
    if ($tracked.Count -gt 0) { throw "A bin or obj folder under src/ or tests/ holds tracked files, such as $($tracked[0]); they would be deleted." }
    foreach ($top in 'src', 'tests') {
        $base = Join-Path $RepoRoot $top
        if (-not (Test-Path -LiteralPath $base -PathType Container)) { continue }
        $folders = @(Get-ChildItem -LiteralPath $base -Directory -Recurse -Force | Where-Object { $_.Name -in 'bin', 'obj' } |
                Sort-Object { $_.FullName.Length })
        foreach ($folder in $folders) {
            if (Test-Path -LiteralPath $folder.FullName) { Remove-Item -LiteralPath $folder.FullName -Recurse -Force }
        }
    }
}

function Get-KgIgnoredBuildInputs {
    <#
    .SYNOPSIS
        Ignored files that a build could read without 'git status' showing them: everything ignored under src/ and
        tests/ (call Clear-KgBuildOutputs first), ignored files at the root that MSBuild, NuGet or the dotnet host read
        (*.user, Directory.Build.*, *.props, *.targets, *.rsp, nuget.config, global.json, .globalconfig), and such files in the
        folders above the repository. Returns the paths.
    #>
    param([string] $RepoRoot = $script:RepoRoot)
    $git = Resolve-KgTool -Name 'git' -What 'git'
    $raw = @(& $git -C $RepoRoot ls-files --others --ignored --exclude-standard --directory -z 2>$null)
    if ($LASTEXITCODE -ne 0) { throw "'git ls-files' failed in $RepoRoot." }
    $found = [System.Collections.Generic.List[string]]::new()
    foreach ($path in (($raw -join "`n").Split([char] 0) | Where-Object { $_ })) {
        if ($path -match '^(src|tests)/') { $found.Add($path); continue }
        if ($path.Contains('/')) { continue }
        foreach ($pattern in $script:BuildInputPatterns) {
            if ($path -like $pattern) { $found.Add($path); break }
        }
    }
    foreach ($file in @(Get-KgAncestorBuildInputs -RepoRoot $RepoRoot)) { $found.Add($file) }
    return @($found)
}

function Get-KgAncestorBuildInputs {
    <#
    .SYNOPSIS
        Files in the folders above the repository (up to the drive root) that MSBuild, NuGet or the dotnet host read:
        Directory.Build.*, Directory.Packages.props, Directory.Solution.*, nuget.config, global.json, .globalconfig.
        Returns the paths.
    .NOTES
        The repository's own Directory.Build.props, Directory.Build.targets, Directory.Build.rsp, Directory.Packages.props
        and global.json stop the upward search of MSBuild and the dotnet host, and the build passes -noAutoResponse; NuGet
        reads every nuget.config and the compiler every .globalconfig on the way, which cannot be stopped. A signing
        build refuses all of them anyway.
    #>
    param([string] $RepoRoot = $script:RepoRoot)
    $found = [System.Collections.Generic.List[string]]::new()
    $folder = Split-Path -Parent ([System.IO.Path]::GetFullPath($RepoRoot))
    while ($folder) {
        foreach ($file in @(Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction SilentlyContinue)) {
            if ($script:AncestorBuildInputs -contains $file.Name) { $found.Add($file.FullName) }
        }
        $folder = Split-Path -Parent $folder
    }
    return @($found)
}

function Assert-KgSigningInputs {
    <#
    .SYNOPSIS
        Throws when another local account could change what a signing build compiles or signs: the checkout and the
        artifacts folder (Assert-KgSafeBuildFolders, which counts the right to create files in every folder above them)
        and no file in a folder above the checkout that MSBuild, NuGet or the dotnet host read
        (Get-KgAncestorBuildInputs). build.ps1 calls it before the build and again right before each signing step, so
        that a file planted while the build runs (a publish takes minutes) is found before anything is signed.
        TreeFolders (the checkout and the artifacts folder) are checked down to every file (Assert-KgSafeBuildFolders).
    #>
    param(
        [Parameter(Mandatory)][string[]] $Folders,
        [string[]] $TreeFolders = @(),
        [string] $RepoRoot = $script:RepoRoot
    )
    Assert-KgSafeBuildFolders -Folders $Folders -TreeFolders $TreeFolders
    $planted = @(Get-KgAncestorBuildInputs -RepoRoot $RepoRoot)
    if ($planted.Count -gt 0) {
        throw ("MSBuild, NuGet or the dotnet host read these files in folders above the checkout, so they could change what a signing build compiles: " +
            "$($planted -join ', '). Delete them, or build from a checkout in a folder without such files above it.")
    }
}

function Get-KgRemoteTagCommit {
    <#
    .SYNOPSIS
        The commit that the tag points at on a remote (git ls-remote; an annotated tag is peeled), or $null when the
        remote has no such tag. Throws when the remote cannot be read.
    #>
    param(
        [Parameter(Mandatory)][string] $Tag,
        [string] $Remote = 'origin',
        [string] $RepoRoot = $script:RepoRoot
    )
    $git = Resolve-KgTool -Name 'git' -What 'git'
    $savedPrompt = $env:GIT_TERMINAL_PROMPT
    $env:GIT_TERMINAL_PROMPT = '0'
    try {
        $output = @(& $git -C $RepoRoot ls-remote --tags $Remote 2>&1)
        $code = $LASTEXITCODE
    }
    finally { $env:GIT_TERMINAL_PROMPT = $savedPrompt }
    if ($code -ne 0) {
        $reason = @($output | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) |
            Select-Object -Last 1
        throw "The tags of the remote '$Remote' could not be read ($(if ($reason) { $reason } else { "git exit code $code" }))."
    }
    $direct = $null
    $peeled = $null
    foreach ($line in $output) {
        if ($line -is [System.Management.Automation.ErrorRecord]) { continue }
        $parts = "$line".Trim() -split '\s+', 2
        if ($parts.Count -ne 2) { continue }
        if ($parts[1] -ceq "refs/tags/$Tag") { $direct = $parts[0] }
        elseif ($parts[1] -ceq "refs/tags/$Tag^{}") { $peeled = $parts[0] }
    }
    if ($peeled) { return $peeled }
    return $direct
}

function Assert-KgReleaseCheckout {
    <#
    .SYNOPSIS
        Throws unless the checkout is clean, has no files marked skip-worktree or assume-unchanged (which 'git status'
        does not check), has no ignored files that the build could read (Get-KgIgnoredBuildInputs; call
        Clear-KgBuildOutputs first), HEAD carries the tag v<Version>, and the tag on the remote (origin) points at
        HEAD too: a signed build must be reproducible from the published tag alone.
    #>
    param(
        [Parameter(Mandatory)][string] $Version,
        [string] $RepoRoot = $script:RepoRoot,
        [string] $Remote = 'origin'
    )
    $git = Resolve-KgTool -Name 'git' -Optional -What 'git'
    if (-not $git) { throw 'A signed build needs git to check the checkout.' }
    $status = & $git -C $RepoRoot status --porcelain --untracked-files=normal 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'A signed build must be made from a git checkout.' }
    if ($status) { throw "A signed build needs a clean checkout; 'git status' lists $(@($status).Count) changed or untracked paths." }
    # 'git status' does not look at files marked skip-worktree (tag S) or assume-unchanged (a lower-case tag), so a
    # local change to them would go into the build unseen.
    $hidden = @(& $git -C $RepoRoot ls-files -v 2>$null | Where-Object { "$_" -cmatch '^([a-z]|S) ' } | ForEach-Object { "$_".Substring(2) })
    if ($LASTEXITCODE -ne 0) { throw "'git ls-files' failed in $RepoRoot." }
    if ($hidden.Count -gt 0) {
        throw ("A signed build needs a checkout in which 'git status' sees every file; these are marked skip-worktree or assume-unchanged: " +
            "$(@($hidden | Select-Object -First 10) -join ', ')$(if ($hidden.Count -gt 10) { " and $($hidden.Count - 10) more" }). " +
            "Clear the marks (git update-index --no-skip-worktree --no-assume-unchanged <file>, or git sparse-checkout disable) and check the files.")
    }
    $ignored = @(Get-KgIgnoredBuildInputs -RepoRoot $RepoRoot)
    if ($ignored.Count -gt 0) {
        throw "A signed build needs a checkout without ignored files that the build could read; delete these: $($ignored -join ', ')."
    }
    $tag = "v$Version"
    $tags = @(& $git -C $RepoRoot tag --points-at HEAD 2>$null | ForEach-Object { "$_".Trim() })
    if ($tags -cnotcontains $tag) {
        throw "A signed build must be made at the tag $tag; HEAD has $(if ($tags.Count) { 'the tags ' + ($tags -join ', ') } else { 'no tag' })."
    }
    $head = "$(& $git -C $RepoRoot rev-parse HEAD 2>$null)".Trim()
    $remoteCommit = Get-KgRemoteTagCommit -Tag $tag -Remote $Remote -RepoRoot $RepoRoot
    if (-not $remoteCommit) { throw "A signed build must be made at a published tag; the remote '$Remote' has no tag $tag (push it first)." }
    if ($remoteCommit -ne $head) {
        throw "The tag $tag on the remote '$Remote' points at $remoteCommit, not at HEAD ($head); the local tag differs from the published one."
    }
}

function Get-KgRuntimePacks {
    <#
    .SYNOPSIS
        The runtime and apphost packs a self-contained publish for Rid used, which the lock files do not cover: name,
        version, source ('nuget' with the SHA-512 NuGet recorded for the package, or 'sdk' for a pack that came with the
        SDK) for Microsoft.NETCore.App.Runtime, Microsoft.AspNetCore.App.Runtime and Microsoft.NETCore.App.Host.
    #>
    param(
        [Parameter(Mandatory)][string] $Rid,
        # The restore result of the publish (project.assets.json); its downloadDependencies name the packs NuGet fetched.
        [string] $AssetsFile = (Join-Path (Split-Path -Parent $script:ServerProject) 'obj' 'project.assets.json'),
        # The runtime version bundled into the stage, for packs that come with the SDK.
        [string] $RuntimeVersion
    )
    $result = [System.Collections.Generic.List[object]]::new()
    $downloads = @{}
    if (Test-Path -LiteralPath $AssetsFile -PathType Leaf) {
        $assets = Get-Content -LiteralPath $AssetsFile -Raw | ConvertFrom-Json
        foreach ($framework in $assets.project.frameworks.PSObject.Properties) {
            if (-not $framework.Value.PSObject.Properties['downloadDependencies']) { continue }
            foreach ($d in @($framework.Value.downloadDependencies)) { $downloads[$d.name] = ($d.version -replace '^\[([^,\]]+).*$', '$1').Trim() }
        }
    }
    $packagesFolder = if ($env:NUGET_PACKAGES) { $env:NUGET_PACKAGES } else { Join-Path ([Environment]::GetFolderPath('UserProfile')) '.nuget' 'packages' }
    $dotnet = Get-Command dotnet -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $dotnetRoot = if ($env:DOTNET_ROOT) { $env:DOTNET_ROOT } elseif ($dotnet) { Split-Path -Parent ((Get-Item -LiteralPath $dotnet.Source).ResolvedTarget ?? $dotnet.Source) } else { $null }
    foreach ($prefix in 'Microsoft.NETCore.App.Runtime', 'Microsoft.AspNetCore.App.Runtime', 'Microsoft.NETCore.App.Host') {
        $name = "$prefix.$Rid"
        if ($downloads.ContainsKey($name)) {
            $version = $downloads[$name]
            $shaFile = Join-Path $packagesFolder $name.ToLowerInvariant() $version.ToLowerInvariant() "$($name.ToLowerInvariant()).$($version.ToLowerInvariant()).nupkg.sha512"
            $sha512 = if (Test-Path -LiteralPath $shaFile -PathType Leaf) { (Get-Content -LiteralPath $shaFile -Raw).Trim() } else { 'unknown' }
            $result.Add([ordered]@{ name = $name; version = $version; source = 'nuget'; sha512 = $sha512 })
        }
        elseif ($dotnetRoot -and $RuntimeVersion -and (Test-Path -LiteralPath (Join-Path $dotnetRoot 'packs' $name $RuntimeVersion) -PathType Container)) {
            $result.Add([ordered]@{ name = $name; version = $RuntimeVersion; source = 'sdk'; sha512 = $null })
        }
    }
    return , $result.ToArray()
}

function Get-KgSdkVersion {
    <#
    .SYNOPSIS
        The .NET SDK version that builds the repository ('dotnet --version' run in the repository root, so that its
        global.json applies and not one in the caller's current folder), or 'unknown'.
    #>
    param([string] $RepoRoot = $script:RepoRoot)
    $dotnet = Resolve-KgTool -Name 'dotnet'
    Push-Location -LiteralPath $RepoRoot
    try { $text = & $dotnet --version 2>$null; $code = $LASTEXITCODE }
    finally { Pop-Location }
    if ($code -eq 0 -and $text) { return "$text".Trim() }
    return 'unknown'
}

function Write-KgManifest {
    <# .SYNOPSIS Writes build-manifest.json and build-manifest.env (version, release date, rid, commit, dirty, SDK, bundled runtime, runtime and apphost packs, file count) into the stage. #>
    param(
        [Parameter(Mandatory)][string] $Stage,
        [Parameter(Mandatory)][string] $Rid,
        [Parameter(Mandatory)][string] $Version,
        # The release date compiled into the build (Get-KgReleaseDate).
        [Parameter(Mandatory)][AllowEmptyString()][string] $ReleaseDate,
        [bool] $Signed = $false
    )
    Assert-KgReleaseDateText $ReleaseDate
    $json = Join-Path $Stage 'build-manifest.json'
    $envFile = Join-Path $Stage 'build-manifest.env'
    Remove-Item -LiteralPath $json, $envFile -Force -ErrorAction SilentlyContinue
    $git = Get-KgGitState
    $count = @(Get-ChildItem -LiteralPath $Stage -Recurse -File).Count
    # The SDK that built the stage and the .NET runtime bundled into it (a self-contained runtimeconfig.json names it).
    $sdk = Get-KgSdkVersion
    $runtime = 'unknown'
    $runtimeConfig = Get-ChildItem -LiteralPath $Stage -Recurse -File -Filter '*.runtimeconfig.json' | Select-Object -First 1
    if ($runtimeConfig) {
        $options = (Get-Content -LiteralPath $runtimeConfig.FullName -Raw | ConvertFrom-Json).runtimeOptions
        $frameworks = @()
        foreach ($property in 'includedFrameworks', 'frameworks', 'framework') {
            if ($options.PSObject.Properties[$property]) { $frameworks += @($options.$property) }
        }
        $netCore = $frameworks | Where-Object { $_.name -eq 'Microsoft.NETCore.App' } | Select-Object -First 1
        if ($netCore) { $runtime = "$($netCore.version)" }
    }
    # The runtime and apphost packs come from NuGet or the SDK, not through the lock files; record which were used.
    $packs = Get-KgRuntimePacks -Rid $Rid -RuntimeVersion $runtime
    $manifest = [ordered]@{
        product   = 'KeysGateway'
        version   = $Version
        releaseDate = $ReleaseDate
        rid       = $Rid
        commit    = $git.Commit
        dirty     = $git.Dirty
        signed    = $Signed
        sdk       = $sdk
        runtime   = $runtime
        runtimePacks = $packs
        fileCount = $count
    }
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($json, ((ConvertTo-Json $manifest -Depth 5) + "`n"), $utf8)
    $lines = @(
        "KG_VERSION=$Version", "KG_RELEASE_DATE=$ReleaseDate", "KG_RID=$Rid", "KG_COMMIT=$($git.Commit)",
        "KG_DIRTY=$($git.Dirty.ToString().ToLowerInvariant())", "KG_SIGNED=$($Signed.ToString().ToLowerInvariant())", "KG_SDK=$sdk", "KG_RUNTIME=$runtime",
        "KG_FILE_COUNT=$count"
    )
    [System.IO.File]::WriteAllText($envFile, (($lines -join "`n") + "`n"), $utf8)
}

function Get-KgBinaryMachine {
    # PE machine (win) or ELF e_machine (linux) of a file as 'x64' / 'arm64', or $null when not recognised.
    param([string] $Path)
    $header = New-Object byte[] 64
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        if ($stream.Read($header, 0, 64) -lt 64) { return $null }
        if ($header[0] -eq 0x4D -and $header[1] -eq 0x5A) {
            $peOffset = [BitConverter]::ToInt32($header, 0x3C)
            $stream.Position = $peOffset + 4
            $machine = New-Object byte[] 2
            [void] $stream.Read($machine, 0, 2)
            switch ([BitConverter]::ToUInt16($machine, 0)) { 0x8664 { return 'x64' } 0xAA64 { return 'arm64' } default { return $null } }
        }
        if ($header[0] -eq 0x7F -and $header[1] -eq 0x45 -and $header[2] -eq 0x4C -and $header[3] -eq 0x46) {
            switch ([BitConverter]::ToUInt16($header, 18)) { 0x3E { return 'x64' } 0xB7 { return 'arm64' } default { return $null } }
        }
        return $null
    }
    finally { $stream.Dispose() }
}

function Assert-KgStage {
    <# .SYNOPSIS Checks a stage (or an unpacked package) for completeness and for the excluded files. #>
    param(
        [Parameter(Mandatory)][string] $Stage,
        [Parameter(Mandatory)][string] $Rid,
        [Parameter(Mandatory)][string] $Version,
        [switch] $Package
    )
    if (-not (Test-Path -LiteralPath $Stage)) { throw "The stage '$Stage' does not exist." }
    $windows = Test-KgWindowsRid $Rid
    $executable = if ($windows) { 'KeysGateway.Server.exe' } else { 'KeysGateway.Server' }
    $required = @($executable, 'KeysGateway.Server.dll', 'KeysGateway.Server.runtimeconfig.json', 'KeysGateway.Server.deps.json',
        'LICENSE.md', 'THIRD-PARTY-NOTICES.md', 'build-manifest.json', "$script:GuideFolder/README.md", "$script:GuideFolder/installation.md")
    $required += $script:CommercialLicenseFiles
    foreach ($name in $required) {
        if (-not (Test-Path -LiteralPath (Join-Path $Stage $name))) { throw "Stage '$Stage' lacks $name." }
    }
    $files = @(Get-ChildItem -LiteralPath $Stage -Recurse -File)
    foreach ($file in $files) {
        foreach ($pattern in $script:ExcludedPatterns) {
            if ($file.Name -like $pattern) { throw "Stage '$Stage' contains the excluded file $($file.FullName)." }
        }
    }
    foreach ($file in $files) {
        if (-not $Package -and $file.Name -eq 'build-manifest.env') { continue }
        $pattern = Find-KgDeniedPattern -Name $file.Name
        if ($pattern) { throw "Stage '$Stage' contains the denied file $($file.FullName) (matches $pattern)." }
    }
    $configs = @($files | Where-Object { $_.Name -like 'appsettings*.json' -and $_.Name -ne $script:ExampleConfig })
    if ($configs.Count -gt 0) { throw "Stage '$Stage' contains a configuration file: $($configs[0].FullName)." }
    $self = if ($windows) { 'coreclr.dll' } else { 'libcoreclr.so' }
    if (-not (Test-Path -LiteralPath (Join-Path $Stage $self))) { throw "Stage '$Stage' is not self-contained ($self is missing)." }

    $machine = Get-KgBinaryMachine (Join-Path $Stage $executable)
    $expected = $Rid.Split('-')[1]
    if ($machine -ne $expected) { throw "$executable in '$Stage' is for '$machine', expected '$expected'." }

    $manifest = Get-Content -LiteralPath (Join-Path $Stage 'build-manifest.json') -Raw | ConvertFrom-Json
    if ($manifest.version -ne $Version) { throw "The manifest version '$($manifest.version)' is not '$Version'." }
    if ($manifest.rid -ne $Rid) { throw "The manifest rid '$($manifest.rid)' is not '$Rid'." }
    if ($null -eq $manifest.PSObject.Properties['releaseDate']) { throw 'The manifest has no release date ("releaseDate").' }
    # Some PowerShell versions read a date-like JSON string as a DateTime.
    $releaseDate = if ($manifest.releaseDate -is [DateTime]) { $manifest.releaseDate.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { "$($manifest.releaseDate)" }
    try { Assert-KgReleaseDateText $releaseDate } catch { throw "The manifest's release date is invalid: $($_.Exception.Message)" }
    if ($null -eq $manifest.PSObject.Properties['signed']) { throw 'The manifest has no "signed" value.' }
    if ((-not $windows) -and $manifest.signed) { throw 'A Linux stage cannot be signed.' }
    $declared = $manifest.fileCount
    $actual = @($files | Where-Object { $_.Name -notlike 'build-manifest.*' }).Count
    if ($declared -ne $actual) { throw "The manifest counts $declared files, the stage has $actual." }

    $product = [System.Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $Stage 'KeysGateway.Server.dll')).ProductVersion
    if (-not $product.StartsWith($Version, [StringComparison]::Ordinal)) {
        throw "KeysGateway.Server.dll has the product version '$product', expected '$Version'."
    }
}

# Access rights in a file system access entry (winnt.h).
$script:RightWriteData = 0x2          # file: write data; folder: create files
$script:RightAppendData = 0x4         # file: append data; folder: create folders
$script:RightDeleteChild = 0x40       # folder: delete (and so rename away) any child
$script:RightDelete = 0x10000         # delete or rename the item itself
$script:RightWriteDac = 0x40000       # change the permissions
$script:RightWriteOwner = 0x80000     # take ownership
$script:RightGenericAll = 0x10000000
$script:RightGenericWrite = 0x40000000

# Reads security descriptors and final paths through handles (Windows only; compiled on first use). A link (junction,
# symbolic link, mount point) is opened itself for its security, and followed for its final path.
$script:NativeFileSystemSource = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class KgNativeFileSystem2
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint length, uint flags);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityInfo(SafeFileHandle handle, int objectType, uint information, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    private const uint ReadControl = 0x20000;
    private const uint ShareAll = 7;
    private const uint OpenExisting = 3;
    private const uint BackupSemantics = 0x02000000;
    private const uint OpenReparsePoint = 0x00200000;

    private static SafeFileHandle Open(string path, uint access, bool noFollow)
    {
        SafeFileHandle handle = CreateFileW(path, access, ShareAll, IntPtr.Zero, OpenExisting, BackupSemantics | (noFollow ? OpenReparsePoint : 0u), IntPtr.Zero);
        if (handle.IsInvalid) throw new IOException(new Win32Exception(Marshal.GetLastWin32Error()).Message + " (" + path + ")");
        return handle;
    }

    // The owner and the access entries of the item itself; a link is not followed.
    public static byte[] GetSecurityDescriptor(string path)
    {
        using (SafeFileHandle handle = Open(path, ReadControl, true))
        {
            IntPtr owner, group, dacl, sacl, descriptor;
            uint result = GetSecurityInfo(handle, 1, 0x1 | 0x4, out owner, out group, out dacl, out sacl, out descriptor);
            if (result != 0) throw new IOException(new Win32Exception((int)result).Message + " (" + path + ")");
            try
            {
                byte[] bytes = new byte[GetSecurityDescriptorLength(descriptor)];
                Marshal.Copy(descriptor, bytes, 0, bytes.Length);
                return bytes;
            }
            finally { LocalFree(descriptor); }
        }
    }

    // The path of the item that the path leads to, with every link on the way (in the item and its folders) resolved.
    public static string GetFinalPath(string path)
    {
        using (SafeFileHandle handle = Open(path, 0, false))
        {
            StringBuilder buffer = new StringBuilder(1024);
            uint length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, 0);
            if (length >= buffer.Capacity)
            {
                buffer = new StringBuilder((int)length + 1);
                length = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, 0);
            }
            if (length == 0) throw new IOException(new Win32Exception(Marshal.GetLastWin32Error()).Message + " (" + path + ")");
            string text = buffer.ToString();
            if (text.StartsWith(@"\\?\UNC\", StringComparison.Ordinal)) return @"\\" + text.Substring(8);
            if (text.StartsWith(@"\\?\", StringComparison.Ordinal)) return text.Substring(4);
            return text;
        }
    }

    // The distinct security descriptors (Base64) of a folder and every folder below it (keys "D:<Base64>"), and with
    // includeFiles of every file below it too (keys "F:<Base64>"), each with the first item that has it, without
    // entering links; the links found are added to Links.
    public static Dictionary<string, string> GetTreeDescriptors(string root, List<string> links, bool includeFiles)
    {
        Dictionary<string, string> result = new Dictionary<string, string>();
        Stack<string> pending = new Stack<string>();
        pending.Push(root);
        EnumerationOptions options = new EnumerationOptions { RecurseSubdirectories = false, AttributesToSkip = 0, IgnoreInaccessible = false };
        while (pending.Count > 0)
        {
            string folder = pending.Pop();
            string key = "D:" + Convert.ToBase64String(GetSecurityDescriptor(folder));
            if (!result.ContainsKey(key)) result[key] = folder;
            foreach (FileSystemInfo entry in new DirectoryInfo(folder).EnumerateFileSystemInfos("*", options))
            {
                if ((entry.Attributes & FileAttributes.ReparsePoint) != 0) { links.Add(entry.FullName); continue; }
                if ((entry.Attributes & FileAttributes.Directory) != 0) { pending.Push(entry.FullName); continue; }
                if (!includeFiles) continue;
                string fileKey = "F:" + Convert.ToBase64String(GetSecurityDescriptor(entry.FullName));
                if (!result.ContainsKey(fileKey)) result[fileKey] = entry.FullName;
            }
        }
        return result;
    }
}
'@

function Initialize-KgNativeFileSystem {
    if (-not ('KgNativeFileSystem2' -as [type])) { Add-Type -TypeDefinition $script:NativeFileSystemSource }
}

function Get-KgFinalPath {
    <# .SYNOPSIS The path an existing item really has: every junction, symbolic link and mount point on the way resolved. #>
    param([Parameter(Mandatory)][string] $Path)
    Initialize-KgNativeFileSystem
    return [KgNativeFileSystem2]::GetFinalPath($Path)
}

function ConvertTo-KgSecurity {
    param([Parameter(Mandatory)][byte[]] $Descriptor)
    $security = [System.Security.AccessControl.FileSecurity]::new()
    $security.SetSecurityDescriptorBinaryForm($Descriptor, [System.Security.AccessControl.AccessControlSections] 'Owner, Access')
    return $security
}

function Get-KgSecurityProblems {
    <# The owner and the access entries of one security descriptor that let accounts outside Trusted use Mask. #>
    param(
        [Parameter(Mandatory)][System.Security.AccessControl.FileSystemSecurity] $Security,
        [Parameter(Mandatory)][int64] $Mask,
        [Parameter(Mandatory)][string[]] $Trusted,
        [Parameter(Mandatory)][string] $Where
    )
    $owner = $Security.GetOwner([System.Security.Principal.SecurityIdentifier])
    if ($null -ne $owner -and $Trusted -notcontains $owner.Value) { "owner $(Get-KgAccountName $owner) of $Where" }
    foreach ($rule in $Security.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        if ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        if ($Trusted -contains $rule.IdentityReference.Value) { continue }
        # App container and capability SIDs (S-1-15-2-*, S-1-15-3-*) only restrict app containers further: such a
        # process also needs access as its own user, so these entries give no other account any access.
        if ($rule.IdentityReference.Value -match '^S-1-15-[23]-') { continue }
        if (([int64] $rule.FileSystemRights -band $Mask) -eq 0) { continue }
        "$(Get-KgAccountName $rule.IdentityReference): $($rule.FileSystemRights) on $Where"
    }
}

function Get-KgTrustedSids {
    return @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
        [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
}

function Get-KgBroadWriteAccess {
    <#
    .SYNOPSIS
        On Windows, why accounts other than SYSTEM, Administrators, TrustedInstaller and the current user could change
        or replace a file or folder, or add a file that a tool reads to a folder above it: an owner outside that set,
        or an access entry that grants another account a right that does so. Returns descriptions such as
        "NT AUTHORITY\Authenticated Users: Modify on C:\Tools"; empty when none.
    .DESCRIPTION
        Which rights count depends on how the item is used:
          - on a file (a program): write data, append data, delete, change permissions, take ownership;
          - on a folder that is the item (a PATH folder, a plug-in folder, the checkout, the artifacts folder, the
            nearest existing folder of a missing one): create files, create folders, delete children, delete, change
            permissions, take ownership;
          - on the folder that holds a program: the same. A program loads libraries from its own folder, and from
            subfolders of it (a <program>.local folder redirects its libraries; dotnet loads host\fxr, sdk and shared);
          - on the folders above a program: delete children, delete, change permissions, take ownership. A program
            reads nothing from these folders, so creating files or folders there (for example the "create folders /
            append data" right that Windows grants Users on a drive root and that folders below it inherit) changes
            nothing it runs. The drive root is not checked.
          - with -UpwardSearch (the checkout and the artifacts folder): tools read files from every folder above them.
            MSBuild looks for Directory.Build.props, Directory.Build.targets and Directory.Build.rsp up to the drive
            root, NuGet reads every NuGet.Config on the way, and the dotnet host looks for global.json. So on those
            folders create files counts as well, and on the drive root create files, change permissions and take
            ownership (on a data drive Windows lets Authenticated Users create files in the root). Create folders alone
            does not count: a folder in an ancestor is not a file that these tools read.
        Generic write counts as create files and create folders, generic all as every right.
        Links (junctions, symbolic links, mount points) count twice: the path as given is checked up to and including
        each link (whoever can replace the link changes what the path leads to), and the final path, with every link
        resolved, is checked as well (the folders above the target are what really holds the item).
    .NOTES
        Any user can create a folder directly under a drive root and then owns it, so owners count as well as
        entries. The security is read from the item itself, without following a link.
    #>
    param(
        [Parameter(Mandatory)] [string] $Path,
        [switch] $UpwardSearch
    )
    if (-not $IsWindows) { return @() }
    Initialize-KgNativeFileSystem
    $trusted = Get-KgTrustedSids
    $replace = $script:RightDelete -bor $script:RightWriteDac -bor $script:RightWriteOwner -bor $script:RightGenericAll
    $fileMask = $replace -bor $script:RightWriteData -bor $script:RightAppendData -bor $script:RightGenericWrite
    $folderMask = $replace -bor $script:RightWriteData -bor $script:RightAppendData -bor $script:RightDeleteChild -bor $script:RightGenericWrite
    $ancestorMask = $replace -bor $script:RightDeleteChild
    if ($UpwardSearch) { $ancestorMask = $ancestorMask -bor $script:RightWriteData -bor $script:RightGenericWrite }
    $rootMask = $script:RightWriteData -bor $script:RightGenericWrite -bor $script:RightGenericAll -bor $script:RightWriteDac -bor $script:RightWriteOwner
    $given = (Resolve-Path -LiteralPath $Path).ProviderPath
    if ($given.Length -gt 3) { $given = $given.TrimEnd('\') }
    $final = Get-KgFinalPath $given
    $isFile = Test-Path -LiteralPath $final -PathType Leaf
    $chains = @($given)
    if (-not [string]::Equals($given, $final, [StringComparison]::OrdinalIgnoreCase)) { $chains += $final }
    $found = [System.Collections.Generic.List[string]]::new()
    for ($c = 0; $c -lt $chains.Count; $c++) {
        $item = $chains[$c]
        $level = 0
        while ($item) {
            $parent = Split-Path -Parent $item
            $mask = if (-not $parent) { if ($UpwardSearch) { $rootMask } else { 0 } }
            elseif ($level -eq 0) { if ($isFile) { $fileMask } else { $folderMask } }
            elseif ($level -eq 1 -and $isFile) { $folderMask }
            else { $ancestorMask }
            $check = $mask -ne 0
            if ($check -and $c -eq 0 -and $chains.Count -gt 1) {
                # The path as given: a link itself, and the folders above every link; what is below a link is in the
                # final path.
                $isLink = ([System.IO.File]::GetAttributes($item) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
                $check = $isLink -or [string]::Equals((Get-KgFinalPath $item), $item, [StringComparison]::OrdinalIgnoreCase)
            }
            if ($check) {
                $security = ConvertTo-KgSecurity ([KgNativeFileSystem2]::GetSecurityDescriptor($item))
                foreach ($problem in @(Get-KgSecurityProblems -Security $security -Mask $mask -Trusted $trusted -Where $item)) {
                    if (-not $found.Contains($problem)) { $found.Add($problem) }
                }
            }
            if (-not $parent) { break }
            $item = $parent
            $level++
        }
    }
    return @($found)
}

function Get-KgTreeWriteAccess {
    <#
    .SYNOPSIS
        On Windows, why accounts other than SYSTEM, Administrators, TrustedInstaller and the current user could add,
        change or replace something in any folder below Folder (for a program such as dotnet that loads files from its
        subfolders): the owner and entries of each subfolder, with the rights that count on a folder that is the item
        (Get-KgBroadWriteAccess). A link below Folder is checked with Get-KgBroadWriteAccess (the link and its final
        path), and the folder it leads to is checked the same way.
        With -IncludeFiles every file below Folder is checked as well (its owner, and the rights that count on a
        program: write, append, delete, change permissions, take ownership), for the checkout and the artifacts folder:
        an account that created a file or folder there before the folder was locked still owns it, and so can still
        change it, whatever the rights it inherits. Without it, files are not checked one by one (a tool folder's
        files inherit its rights unless someone with the right to change them gave them others).
    #>
    param(
        [Parameter(Mandatory)][string] $Folder,
        [switch] $IncludeFiles
    )
    if (-not $IsWindows) { return @() }
    Initialize-KgNativeFileSystem
    $trusted = Get-KgTrustedSids
    $replace = $script:RightDelete -bor $script:RightWriteDac -bor $script:RightWriteOwner -bor $script:RightGenericAll
    $folderMask = $replace -bor $script:RightWriteData -bor $script:RightAppendData -bor $script:RightDeleteChild -bor $script:RightGenericWrite
    $fileMask = $replace -bor $script:RightWriteData -bor $script:RightAppendData -bor $script:RightGenericWrite
    $found = [System.Collections.Generic.List[string]]::new()
    $visited = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $pending = [System.Collections.Generic.Stack[string]]::new()
    $pending.Push((Get-KgFinalPath $Folder))
    while ($pending.Count -gt 0) {
        $root = $pending.Pop()
        if (-not $visited.Add($root)) { continue }
        $links = [System.Collections.Generic.List[string]]::new()
        $descriptors = [KgNativeFileSystem2]::GetTreeDescriptors($root, $links, [bool] $IncludeFiles)
        foreach ($entry in $descriptors.GetEnumerator()) {
            $isFile = $entry.Key.StartsWith('F:', [StringComparison]::Ordinal)
            $where = if ($isFile) { "$($entry.Value) (and any other file below $root with the same owner and rights)" }
            elseif ($entry.Value -eq $root) { "$root (and folders below it)" }
            else { "$($entry.Value) (and other folders below $root)" }
            $security = ConvertTo-KgSecurity ([Convert]::FromBase64String($entry.Key.Substring(2)))
            foreach ($problem in @(Get-KgSecurityProblems -Security $security -Mask $(if ($isFile) { $fileMask } else { $folderMask }) -Trusted $trusted -Where $where)) {
                if (-not $found.Contains($problem)) { $found.Add($problem) }
            }
        }
        foreach ($link in $links) {
            foreach ($problem in @(Get-KgBroadWriteAccess -Path $link)) { if (-not $found.Contains($problem)) { $found.Add($problem) } }
            $target = Get-KgFinalPath $link
            if (Test-Path -LiteralPath $target -PathType Container) { $pending.Push($target) }
        }
    }
    return @($found)
}

function Get-KgAccountName {
    param([System.Security.Principal.SecurityIdentifier] $Sid)
    try { return $Sid.Translate([System.Security.Principal.NTAccount]).Value } catch { return $Sid.Value }
}

# Programs that load files from the subfolders of their own folder; those folders are checked as a whole.
$script:TreeTools = @('dotnet.exe', 'dotnet')
# Folders whose presence in a folder above a program marks the root of an MSYS2 or Git for Windows installation: the
# programs there load libraries from sibling folders (Git\cmd\git.exe runs Git\mingw64\bin\git.exe, which loads
# Git\mingw64\bin and Git\usr\bin) and the MSYS runtime reads its settings from <root>\etc.
$script:MsysRootMarkers = @('mingw64', 'mingw32', 'clangarm64', 'clang64', 'ucrt64')
$script:MsysRuntime = Join-Path 'usr' 'bin' 'msys-2.0.dll'
# The name under which the tool trees found safe in a build are kept in the process (see Get-KgToolTreeCache).
$script:ToolTreeCacheName = 'KeysGateway.Build.CheckedToolTrees'
# Tool trees found safe outside a build, for as long as this module is loaded.
$script:LocalToolTreeCache = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)

function Start-KgToolTreeCache {
    <#
    .SYNOPSIS
        Starts a new cache of the tool trees found safe (Get-KgToolTreeCache) for one build; build.ps1 calls it first
        and Stop-KgToolTreeCache at the end, so that nothing found in one build is trusted in the next.
    #>
    [AppDomain]::CurrentDomain.SetData($script:ToolTreeCacheName, [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase))
}

function Stop-KgToolTreeCache {
    <# .SYNOPSIS Drops the cache of the build (Start-KgToolTreeCache). #>
    [AppDomain]::CurrentDomain.SetData($script:ToolTreeCacheName, $null)
}

function Get-KgToolTreeCache {
    <#
    .SYNOPSIS
        The tool trees found safe: folder -> stamp (Get-KgToolTreeStamp). During a build (Start-KgToolTreeCache) the
        cache is kept in the process, not in this module, so that it survives the module's re-import with -Force by
        sign.ps1 and the packagers (the check of a dotnet installation takes minutes); otherwise it lives as long as
        this import of the module.
    #>
    $cache = [AppDomain]::CurrentDomain.GetData($script:ToolTreeCacheName)
    if ($cache -is [System.Collections.Generic.Dictionary[string, string]]) { return , $cache }
    return , $script:LocalToolTreeCache
}

function Get-KgToolTreeStamp {
    # Changes when the tree's root is replaced, renamed or gets an entry added or removed; a cached result is used only
    # while it is unchanged.
    param([Parameter(Mandatory)][string] $Folder)
    $item = [System.IO.DirectoryInfo]::new($Folder)
    return "$($item.CreationTimeUtc.Ticks)/$($item.LastWriteTimeUtc.Ticks)"
}

function Get-KgToolTreeRoot {
    <#
    .SYNOPSIS
        The folder whose whole tree a program loads files from, or $null: the folder of dotnet (host\fxr, the SDK and
        the runtime are below it), and the root of an MSYS2 or Git for Windows installation for a program inside one
        (the program's folder, its parent or the one above that, when it holds usr\bin\msys-2.0.dll or a mingw64,
        mingw32, clangarm64, clang64 or ucrt64 folder; a drive root does not count). Path is the program's final path.
        Windows only.
    #>
    param([Parameter(Mandatory)][string] $Path)
    if (-not $IsWindows) { return $null }
    $folder = Split-Path -Parent $Path
    if ($script:TreeTools -contains [System.IO.Path]::GetFileName($Path)) { return $folder }
    for ($level = 0; $level -lt 3 -and $folder -and (Split-Path -Parent $folder); $level++) {
        if (Test-Path -LiteralPath (Join-Path $folder $script:MsysRuntime) -PathType Leaf) { return $folder }
        foreach ($marker in $script:MsysRootMarkers) {
            if (Test-Path -LiteralPath (Join-Path $folder $marker) -PathType Container) { return $folder }
        }
        $folder = Split-Path -Parent $folder
    }
    return $null
}

function Assert-KgTrustedTool {
    <#
    .SYNOPSIS
        Throws when another account can change a build tool that runs while the signing token is present: the program
        and the folders above it (Get-KgBroadWriteAccess, links resolved), and every folder below the folder the
        program loads files from (Get-KgToolTreeRoot, Get-KgTreeWriteAccess): dotnet's own folder, and the root of an
        MSYS2 or Git for Windows installation (git, ssh or bsdtar from there load libraries from sibling folders).
        A tree found safe is not walked again in the same build while its root is unchanged (Get-KgToolTreeCache).
    #>
    param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $What)
    try {
        $found = @(Get-KgBroadWriteAccess -Path $Path)
        $tree = if ($found.Count -eq 0) { Get-KgToolTreeRoot -Path (Get-KgFinalPath $Path) } else { $null }
        if ($tree) {
            $cache = Get-KgToolTreeCache
            $stamp = Get-KgToolTreeStamp -Folder $tree
            $cached = $null
            if (-not ($cache.TryGetValue($tree, [ref] $cached) -and $cached -eq $stamp)) {
                $found = @(Get-KgTreeWriteAccess -Folder $tree)
                if ($found.Count -eq 0) { $cache[$tree] = $stamp } else { [void] $cache.Remove($tree) }
            }
        }
    }
    catch { throw "$What '$Path' cannot be checked: its rights or those of a folder above or below it cannot be read ($($_.Exception.Message))." }
    if ($found.Count -gt 0) {
        throw "$What '$Path' can be changed by other local accounts ($($found -join '; ')). Restrict the folder as described in setup/README.md (Protect the signing machine)."
    }
}

function Find-KgInnoCompiler {
    <#
    .SYNOPSIS
        The path of Inno Setup's ISCC.exe: -InnoSetupPath (the folder or the file), then KEYSGATEWAY_ISCC, then
        the location Inno Setup's own installer registered, then Program Files. A folder that any user could create
        (such as C:\Libs) is never searched: the compiler runs while the signing token is present.
    #>
    param([string] $InnoSetupPath)
    $candidates = [System.Collections.Generic.List[string]]::new()
    foreach ($given in $InnoSetupPath, $env:KEYSGATEWAY_ISCC) {
        if ([string]::IsNullOrWhiteSpace($given)) { continue }
        $file = if (Test-Path -LiteralPath $given -PathType Container) { Join-Path $given 'ISCC.exe' } else { $given }
        # An explicit choice that does not exist is an error, not a reason to look elsewhere.
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "ISCC.exe not found at '$file' (from -InnoSetupPath or KEYSGATEWAY_ISCC)." }
        $found = (Resolve-Path -LiteralPath $file).Path
        Assert-KgTrustedTool -Path $found -What 'The Inno Setup compiler'
        return $found
    }
    foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall') {
        $entry = Get-ItemProperty -LiteralPath (Join-Path $root 'Inno Setup 6_is1') -ErrorAction SilentlyContinue
        if ($entry -and $entry.PSObject.Properties['InstallLocation'] -and $entry.InstallLocation) {
            $candidates.Add((Join-Path $entry.InstallLocation 'ISCC.exe'))
        }
    }
    foreach ($programFiles in ${env:ProgramFiles(x86)}, $env:ProgramFiles) {
        if ($programFiles) { $candidates.Add((Join-Path $programFiles 'Inno Setup 6' 'ISCC.exe')) }
    }
    foreach ($file in $candidates) {
        if (Test-Path -LiteralPath $file -PathType Leaf) {
            $found = (Resolve-Path -LiteralPath $file).Path
            Assert-KgTrustedTool -Path $found -What 'The Inno Setup compiler'
            return $found
        }
    }
    throw "Inno Setup 6 (ISCC.exe) was not found. Install Inno Setup 6.3 or later, or name it with -InnoSetupPath or KEYSGATEWAY_ISCC."
}

function New-KgTarGz {
    <# .SYNOPSIS Writes a .tar.gz of a directory under a root folder name: directories and executables 0755, other files 0644, owner root (0/0). #>
    param(
        [Parameter(Mandatory)][string] $Source,
        [Parameter(Mandatory)][string] $Destination,
        [Parameter(Mandatory)][string] $RootName,
        [string[]] $ExecutableNames = @()
    )
    Add-Type -AssemblyName System.Formats.Tar -ErrorAction SilentlyContinue
    $sourceFull = (Resolve-Path -LiteralPath $Source).Path.TrimEnd('\', '/')
    $dirMode = [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite -bor [System.IO.UnixFileMode]::UserExecute -bor
        [System.IO.UnixFileMode]::GroupRead -bor [System.IO.UnixFileMode]::GroupExecute -bor
        [System.IO.UnixFileMode]::OtherRead -bor [System.IO.UnixFileMode]::OtherExecute
    $fileMode = [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite -bor
        [System.IO.UnixFileMode]::GroupRead -bor [System.IO.UnixFileMode]::OtherRead
    if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Force }
    New-Item -ItemType Directory -Path (Split-Path -Parent ([System.IO.Path]::GetFullPath($Destination))) -Force | Out-Null

    $output = [System.IO.File]::Create([System.IO.Path]::GetFullPath($Destination))
    try {
        $gzip = [System.IO.Compression.GZipStream]::new($output, [System.IO.Compression.CompressionLevel]::Optimal)
        try {
            $writer = [System.Formats.Tar.TarWriter]::new($gzip, [System.Formats.Tar.TarEntryFormat]::Pax, $false)
            try {
                $add = {
                    param([string] $EntryName, [string] $Path, [bool] $IsDirectory, [System.IO.UnixFileMode] $Mode)
                    $type = if ($IsDirectory) { [System.Formats.Tar.TarEntryType]::Directory } else { [System.Formats.Tar.TarEntryType]::RegularFile }
                    $entry = [System.Formats.Tar.PaxTarEntry]::new($type, $EntryName)
                    $entry.Mode = $Mode
                    $entry.Uid = 0
                    $entry.Gid = 0
                    $entry.UserName = 'root'
                    $entry.GroupName = 'root'
                    $entry.ModificationTime = if ($Path) { [DateTimeOffset] (Get-Item -LiteralPath $Path).LastWriteTimeUtc } else { [DateTimeOffset]::UtcNow }
                    $stream = $null
                    try {
                        if (-not $IsDirectory) {
                            $stream = [System.IO.File]::OpenRead($Path)
                            $entry.DataStream = $stream
                        }
                        $writer.WriteEntry($entry)
                    }
                    finally { if ($stream) { $stream.Dispose() } }
                }
                & $add $RootName $null $true $dirMode
                $items = Get-ChildItem -LiteralPath $sourceFull -Recurse -Force | Sort-Object { $_.FullName } -CaseSensitive
                foreach ($item in $items) {
                    $relative = $item.FullName.Substring($sourceFull.Length).TrimStart('\', '/').Replace('\', '/')
                    $entryName = "$RootName/$relative"
                    if ($item.PSIsContainer) {
                        & $add $entryName $item.FullName $true $dirMode
                    }
                    else {
                        $mode = if ($ExecutableNames -contains $item.Name) { $dirMode } else { $fileMode }
                        & $add $entryName $item.FullName $false $mode
                    }
                }
            }
            finally { $writer.Dispose() }
        }
        finally { $gzip.Dispose() }
    }
    finally { $output.Dispose() }
}

function New-KgZip {
    <# .SYNOPSIS Writes a .zip of a directory under a root folder name (forward-slash entry names). #>
    param(
        [Parameter(Mandatory)][string] $Source,
        [Parameter(Mandatory)][string] $Destination,
        [Parameter(Mandatory)][string] $RootName
    )
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    $sourceFull = (Resolve-Path -LiteralPath $Source).Path.TrimEnd('\', '/')
    $destinationFull = [System.IO.Path]::GetFullPath($Destination)
    if (Test-Path -LiteralPath $destinationFull) { Remove-Item -LiteralPath $destinationFull -Force }
    New-Item -ItemType Directory -Path (Split-Path -Parent $destinationFull) -Force | Out-Null
    $zip = [System.IO.Compression.ZipFile]::Open($destinationFull, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        # Empty directories need an entry of their own.
        foreach ($directory in (Get-ChildItem -LiteralPath $sourceFull -Recurse -Directory -Force | Where-Object { -not (Get-ChildItem -LiteralPath $_.FullName -Force) })) {
            $relative = $directory.FullName.Substring($sourceFull.Length).TrimStart('\', '/').Replace('\', '/')
            [void] $zip.CreateEntry("$RootName/$relative/")
        }
        foreach ($file in (Get-ChildItem -LiteralPath $sourceFull -Recurse -File -Force | Sort-Object { $_.FullName } -CaseSensitive)) {
            $relative = $file.FullName.Substring($sourceFull.Length).TrimStart('\', '/').Replace('\', '/')
            [void] [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $zip, $file.FullName, "$RootName/$relative", [System.IO.Compression.CompressionLevel]::Optimal)
        }
    }
    finally { $zip.Dispose() }
}

function Test-KgSshHost {
    <#
    .SYNOPSIS
        Probes a host with ssh -o BatchMode=yes (key authentication, 10 seconds to connect) running "true". Returns
        $null when the host answers, otherwise the reason (ssh's last error line).
    #>
    param([Parameter(Mandatory)][string] $Target)
    $ssh = Resolve-KgTool -Name $(if ($env:KEYSGATEWAY_SSH) { $env:KEYSGATEWAY_SSH } else { 'ssh' }) -What 'ssh'
    # -n: no standard input. Started from a console, the Windows ssh otherwise keeps reading it after the command has
    # ended and returns only when a key is pressed.
    $output = @(& $ssh -n -o BatchMode=yes -o ConnectTimeout=10 $Target true 2>&1 | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    if ($LASTEXITCODE -eq 0) { return $null }
    if ($output.Count -gt 0) { return $output[-1] }
    return "ssh exit code $LASTEXITCODE"
}

function Wait-KgSshHost {
    <#
    .SYNOPSIS
        Makes sure that every given host answers over ssh. Lists the hosts that do not, asks the operator to start
        them, and probes those again after Enter; Q stops (throws). Without a console to ask (input redirected, for
        example in CI) it throws at once.
    .PARAMETER Hosts
        [user@]host -> what it is needed for (an ordered dictionary keeps the order).
    .PARAMETER ReadAnswer
        Reads the operator's answer (default: Read-Host); for tests.
    #>
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary] $Hosts,
        [scriptblock] $ReadAnswer
    )
    $pending = @($Hosts.Keys)
    while ($true) {
        $down = [ordered]@{}
        foreach ($target in $pending) {
            Write-Host "Checking the build machine $target ($($Hosts[$target])) over SSH..."
            $reason = Test-KgSshHost -Target $target
            if ($reason) { $down[$target] = $reason }
        }
        if ($down.Count -eq 0) { return }
        Write-Host ''
        Write-Host 'These build machines do not answer over SSH:'
        foreach ($target in $down.Keys) { Write-Host "  $target ($($Hosts[$target])): $($down[$target])" }
        if (-not $ReadAnswer -and [Console]::IsInputRedirected) {
            throw "Build machines not available: $(@($down.Keys) -join ', ')."
        }
        Write-Host 'Start them (or fix SSH access), then press Enter to check again, or type Q and Enter to stop.'
        $answer = if ($ReadAnswer) { & $ReadAnswer } else { Read-Host }
        if ("$answer".Trim() -match '^(q|quit)$') { throw "Stopped: build machines not available: $(@($down.Keys) -join ', ')." }
        $pending = @($down.Keys)
    }
}

Export-ModuleMember -Function Get-KgDeniedPatterns, Find-KgDeniedPattern, Assert-KgNoDeniedFiles, Assert-KgReleaseDateText, Get-KgReleaseDate, Invoke-KgPublishLicenseCheck, Get-KgRepoRoot, Get-KgRids, Test-KgWindowsRid, Get-KgVersion, Assert-KgVersionText, Invoke-KgNative, Find-KgInnoCompiler, Get-KgBroadWriteAccess, Assert-KgTrustedTool, Assert-KgReleaseCheckout,
    Test-KgSigningBuild, Resolve-KgTool, Get-KgUnsafePathFolders, Get-KgUnsafeFolderReasons, Assert-KgSafeBuildFolders, Assert-KgSafePath, Get-KgDockerPluginFolders, Assert-KgSafeDockerPlugins, Invoke-KgSigningCommand, Get-KgPeSigningCommand, Get-KgLinuxSigningCommand,
    Clear-KgBuildOutputs, Get-KgIgnoredBuildInputs, Get-KgAncestorBuildInputs, Assert-KgSigningInputs, Get-KgRemoteTagCommit, Get-KgFinalPath, Get-KgTreeWriteAccess,
    Get-KgToolTreeRoot, Get-KgToolTreeCache, Start-KgToolTreeCache, Stop-KgToolTreeCache,
    Invoke-KgPublish, Get-KgRuntimePacks, Get-KgRepositoryUrl, Get-KgGuideUrl, Copy-KgGuide, ConvertTo-KgLicenseText, Export-KgLicenseTexts, New-KgStage, Get-KgSdkVersion, Write-KgManifest, Assert-KgStage, New-KgTarGz, New-KgZip, Test-KgSshHost, Wait-KgSshHost
