#Requires -Version 7.3
# Shared build helpers for the KeysGateway packages (see setup/README.md).
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path
$script:ServerProject = Join-Path $script:RepoRoot 'src' 'KeysGateway.Server' 'KeysGateway.Server.csproj'

# The runtime identifiers that are built.
$script:AllRids = @('win-x64', 'win-arm64', 'linux-x64', 'linux-arm64')

# Files a package must not contain: symbols, configuration (only the example is shipped), documentation XML, IIS config.
$script:ExcludedPatterns = @('*.pdb', '*.xml', 'web.config')
$script:ExampleConfig = 'appsettings.example.json'
# Key material, secrets and configuration must never be in a stage or a package (the manifest .env is allowed in a stage only).
$script:DeniedPatterns = @('*.pem', '*.pfx', '*.key', '*.snk', '*.env', 'appsettings.json')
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
    .SYNOPSIS Copies the user guide (docs/guide/*.md) to a folder, with LF line endings.
    .DESCRIPTION Links that leave the guide (../../<path>) become links to the repository at the release tag. A link to
    another page of the guide must name a page that exists; any other relative link fails the build.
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
            if ($names -notcontains $file) { throw "$($page.Name) links to '$target', which is not a page of the guide." }
        }
        [System.IO.File]::WriteAllText((Join-Path $Destination $page.Name), $text, $utf8)
    }
}

function Get-KgDeniedPatterns {
    <# .SYNOPSIS File name patterns that must not occur in a stage or package. #>
    return , $script:DeniedPatterns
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
        [string] $Version
    )
    if ($script:AllRids -notcontains $Rid) { throw "Unknown runtime identifier '$Rid'." }
    if (Test-Path -LiteralPath $Out) { Remove-Item -LiteralPath $Out -Recurse -Force }
    $arguments = @(
        'publish', $script:ServerProject, '-c', 'Release', '-r', $Rid, '--self-contained', 'true',
        '-o', $Out, '-p:PublishSingleFile=false', '-p:PublishTrimmed=false',
        '-p:DebugType=None', '-p:DebugSymbols=false', '-p:TreatWarningsAsErrors=true', '-nologo'
    )
    if ($Version) {
        $numeric = ($Version -split '-')[0]
        $arguments += @("-p:Version=$Version", "-p:FileVersion=$numeric", "-p:AssemblyVersion=$numeric")
    }
    Invoke-KgNative -File 'dotnet' -Arguments $arguments -WorkingDirectory $script:RepoRoot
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
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $head = & git -C $script:RepoRoot rev-parse HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and $head) {
            $commit = "$head".Trim()
            $status = & git -C $script:RepoRoot status --porcelain 2>$null
            $dirty = [bool] $status
        }
    }
    return [pscustomobject]@{ Commit = $commit; Dirty = $dirty }
}

function Write-KgManifest {
    <# .SYNOPSIS Writes build-manifest.json and build-manifest.env (version, rid, commit, dirty, file count) into the stage. #>
    param(
        [Parameter(Mandatory)][string] $Stage,
        [Parameter(Mandatory)][string] $Rid,
        [Parameter(Mandatory)][string] $Version,
        [bool] $Signed = $false
    )
    $json = Join-Path $Stage 'build-manifest.json'
    $envFile = Join-Path $Stage 'build-manifest.env'
    Remove-Item -LiteralPath $json, $envFile -Force -ErrorAction SilentlyContinue
    $git = Get-KgGitState
    $count = @(Get-ChildItem -LiteralPath $Stage -Recurse -File).Count
    $manifest = [ordered]@{
        product   = 'KeysGateway'
        version   = $Version
        rid       = $Rid
        commit    = $git.Commit
        dirty     = $git.Dirty
        signed    = $Signed
        fileCount = $count
    }
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($json, ((ConvertTo-Json $manifest) + "`n"), $utf8)
    $lines = @(
        "KG_VERSION=$Version", "KG_RID=$Rid", "KG_COMMIT=$($git.Commit)",
        "KG_DIRTY=$($git.Dirty.ToString().ToLowerInvariant())", "KG_SIGNED=$($Signed.ToString().ToLowerInvariant())", "KG_FILE_COUNT=$count"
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
        foreach ($pattern in $script:DeniedPatterns) {
            if ($file.Name -like $pattern -and -not (-not $Package -and $file.Name -eq 'build-manifest.env')) {
                throw "Stage '$Stage' contains the denied file $($file.FullName) (matches $pattern)."
            }
        }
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

function Find-KgInnoCompiler {
    <#
    .SYNOPSIS
        The path of Inno Setup's ISCC.exe: -InnoSetupPath (the folder or the file), then KEYSGATEWAY_ISCC, then
        C:\Libs\Inno Setup 6, then the location Inno Setup's own installer registered, then Program Files.
    #>
    param([string] $InnoSetupPath)
    $candidates = [System.Collections.Generic.List[string]]::new()
    foreach ($given in $InnoSetupPath, $env:KEYSGATEWAY_ISCC) {
        if ([string]::IsNullOrWhiteSpace($given)) { continue }
        $file = if (Test-Path -LiteralPath $given -PathType Container) { Join-Path $given 'ISCC.exe' } else { $given }
        # An explicit choice that does not exist is an error, not a reason to look elsewhere.
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "ISCC.exe not found at '$file' (from -InnoSetupPath or KEYSGATEWAY_ISCC)." }
        return (Resolve-Path -LiteralPath $file).Path
    }
    $candidates.Add('C:\Libs\Inno Setup 6\ISCC.exe')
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
        if (Test-Path -LiteralPath $file -PathType Leaf) { return (Resolve-Path -LiteralPath $file).Path }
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
    $ssh = if ($env:KEYSGATEWAY_SSH) { $env:KEYSGATEWAY_SSH } else { 'ssh' }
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

Export-ModuleMember -Function Get-KgDeniedPatterns, Get-KgRepoRoot, Get-KgRids, Test-KgWindowsRid, Get-KgVersion, Assert-KgVersionText, Invoke-KgNative, Find-KgInnoCompiler,
    Invoke-KgPublish, Get-KgRepositoryUrl, Get-KgGuideUrl, Copy-KgGuide, ConvertTo-KgLicenseText, Export-KgLicenseTexts, New-KgStage, Write-KgManifest, Assert-KgStage, New-KgTarGz, New-KgZip, Test-KgSshHost, Wait-KgSshHost
