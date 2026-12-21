#Requires -Version 7.3
<#
.SYNOPSIS
    Checks the .deb and .rpm a Linux builder returned against the stage they were made from.
.DESCRIPTION
    The builder (a container on a possibly remote Docker engine, or a build host over ssh) is not trusted with what is
    signed. Before the packages are signed, make-packages-linux.ps1 compares them here, on the release machine, with
    hashes computed from the local stage, pack/ and the installer messages before the bundle was sent:
      Get-KgExpectedPayload    the package path and SHA-256 of every file pack.sh puts into the packages
      Assert-KgPackagePayload  reads a package with bsdtar (libarchive: ar, rpm, xz, zstd) and .NET's TarReader and
                               refuses it unless every file is expected with the expected content, every entry is a
                               regular file or a directory of the package, owned by root, with the modes pack.sh sets
                               (executables 0755, everything else 0644, directories 0755; no set-user-ID or
                               set-group-ID bits), and the maintainer scripts are the ones in pack/ (the .deb's control
                               scripts byte for byte; the .rpm's scriptlets from pack/rpm/keysgateway.spec, its file
                               list, modes, owners and SHA-256 digests in the header, and only the allowed header tags); the .deb must
                               hold exactly debian-binary, control.tar.* and data.tar.*, in this order
    Generated documentation (usr/share/doc/keysgateway/copyright, and changelog.Debian.gz in the .deb) is allowed
    without a hash; it is never executed. bsdtar (with xz support) is the program KEYSGATEWAY_BSDTAR names (a full path),
    else System32\tar.exe on Windows, or bsdtar from PATH when that tar.exe has no xz support, and bsdtar
    (libarchive-tools) elsewhere. An rpm header with a tag twice is refused. The entries of the .deb's control.tar must
    be owned by root (uid and gid 0, and the names root/root), as those of its data.tar.
    A file whose name matches a denied pattern of the stage (Get-KgDeniedPatterns: key material, certificates with
    private keys, licence key files, the licence key generator library, test signing material, configuration) is
    refused in a package even when the stage holds it too; the installer bundle is checked the same way
    (Assert-KgNoDeniedFiles in New-KgInstallerBundle, which writes the bundle for make-packages-linux.ps1).
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The denied file names (Find-KgDeniedPattern), the license texts and the tar writer, and the shell messages of the
# installer bundle; already loaded when make-packages-linux.ps1 imports this module.
Import-Module (Join-Path $PSScriptRoot '..' 'Common' 'KgBuild.psm1')
Import-Module (Join-Path $PSScriptRoot '..' 'Localization' 'SetupMessages.psm1')

$script:PackRoot = Join-Path $PSScriptRoot 'pack'
$script:Executables = @('opt/keysgateway/KeysGateway.Server', 'opt/keysgateway/createdump', 'usr/bin/keysgateway')
$script:GeneratedDocs = @('usr/share/doc/keysgateway/copyright')
$script:GeneratedDebDocs = @('usr/share/doc/keysgateway/changelog.Debian.gz')
$script:DocRoot = 'usr/share/doc/keysgateway'
$script:DebScripts = @('preinst', 'postinst', 'prerm', 'postrm')
# rpm header tags (rpmtag.h).
$script:RpmTag = @{
    PreIn = 1023; PostIn = 1024; PreUn = 1025; PostUn = 1026; FileModes = 1030; FileDigests = 1035; FileUserName = 1039
    FileGroupName = 1040; RequireName = 1049; PreInProg = 1085; PostInProg = 1086; PreUnProg = 1087; PostUnProg = 1088
    DirIndexes = 1116; BaseNames = 1117; DirNames = 1118; FileDigestAlgo = 5011
}
# The only tags the main header may have (rpmtag.h): what rpmbuild 4.x writes for keysgateway.spec, a plain package
# without triggers or relocation. Anything else is refused, among it every other script (%pretrans, %posttrans and
# their programs 1151-1154, %verify, triggers, file triggers, %preuntrans, %postuntrans), file capabilities (5010),
# Obsoletes, Conflicts and the weak dependencies, which can remove or block other packages, relocation prefixes and the
# old file list (1027), which the header's file list checks would not see. A builder with a newer rpm that adds a
# harmless tag fails here; add the tag after checking what it means.
$script:AllowedRpmTags = [System.Collections.Generic.HashSet[int]]::new([int[]] @(
        63, 100,                                    # header region (immutable), i18n table
        1000, 1001, 1002, 1004, 1005, 1006, 1007,   # name, version, release, summary, description, build time, build host
        1009, 1010, 1011, 1014, 1015, 1016, 1020,   # size, distribution, vendor, license, packager, group, URL
        1021, 1022, 1044, 1064, 1094, 1122, 1123,   # os, arch, source rpm, rpm version, cookie, optflags, dist URL
        1124, 1125, 1126, 1132, 1046, 5009, 5012,   # payload format, compressor, flags; platform; archive size, long size, bug URL
        1023, 1024, 1025, 1026,                     # %pre, %post, %preun, %postun (compared with the spec)
        1085, 1086, 1087, 1088,                     # their programs (/bin/sh)
        5020, 5021, 5022, 5023,                     # their flags (checked below)
        1047, 1112, 1113,                           # provides (checked below)
        1048, 1049, 1050,                           # requires (checked below)
        1028, 1030, 1033, 1034, 1035, 1036, 1037,   # file sizes, modes, rdevs, mtimes, digests, link targets, flags
        1039, 1040, 1045, 1095, 1096, 1097,         # file user, group, verify flags, devices, inodes, languages
        1116, 1117, 1118, 5008, 5011,               # dir indexes, base names, dir names, long file sizes, digest algorithm
        1140, 1141, 1142, 1143, 1144, 1145, 1146,   # file colors, classes, class dictionary, file dependencies; source id
        1080, 1081, 1082,                           # changelog
        5062, 5092, 5093, 5097                      # encoding, payload digest, its algorithm, alternative payload digest
    ))
# Scriptlet flags rpm may store; RPMSCRIPT_FLAG_EXPAND (1) and _QFORMAT (2) would rewrite the scriptlet at installation.
$script:AllowedScriptFlags = 0x10000   # RPMSCRIPT_FLAG_CRITICAL
# Provides names rpmbuild adds itself (AutoReqProv is off): the package name, alone or with its architecture.
$script:ProvideNamePattern = '^keysgateway(\([A-Za-z0-9_-]+\))?$'

function Get-KgSha256([string] $Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-KgStreamSha256([System.IO.Stream] $Stream) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return [Convert]::ToHexString($sha.ComputeHash($Stream)).ToLowerInvariant() } finally { $sha.Dispose() }
}

function Get-KgBsdTar {
    <#
    .SYNOPSIS
        The bsdtar that reads the packages: the program KEYSGATEWAY_BSDTAR names (a full path; then no other is
        tried), else tar.exe of Windows (libarchive), else bsdtar from PATH. It must be bsdtar built with liblzma
        ('--version' lists it): both packages are compressed with xz. tar.exe of older Windows versions (bsdtar 3.5.2)
        has no xz support. KEYSGATEWAY_BSDTAR names a bsdtar (for example MSYS2's usr\bin\bsdtar.exe) without putting
        its folder, and the other programs in it (gpg, ssh, scp, tar), on PATH.
    #>
    param([string[]] $Candidates)
    if (-not $PSBoundParameters.ContainsKey('Candidates') -and -not [string]::IsNullOrWhiteSpace($env:KEYSGATEWAY_BSDTAR)) {
        $named = $env:KEYSGATEWAY_BSDTAR.Trim().Trim('"')
        if (-not [System.IO.Path]::IsPathFullyQualified($named)) { throw "KEYSGATEWAY_BSDTAR must name bsdtar by its full path; it is '$named'." }
        if (-not (Test-Path -LiteralPath $named -PathType Leaf)) { throw "KEYSGATEWAY_BSDTAR names '$named', which does not exist." }
        $Candidates = @($named)
    }
    if (-not $PSBoundParameters.ContainsKey('Candidates') -and $null -eq $Candidates) {
        $Candidates = @()
        if ($IsWindows) { $Candidates += Join-Path ([Environment]::SystemDirectory) 'tar.exe' }
        $command = Get-Command bsdtar -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($command) { $Candidates += $command.Source }
    }
    $rejected = [System.Collections.Generic.List[string]]::new()
    foreach ($candidate in $Candidates) {
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { $rejected.Add("${candidate}: not found"); continue }
        # In a signing build (KgBuild.psm1, Test-KgSigningBuild) every program run must be safe from other accounts.
        if ($env:KEYSGATEWAY_SIGNING_BUILD -eq '1') { Assert-KgTrustedTool -Path $candidate -What 'bsdtar' }
        $version = "$(& $candidate --version 2>&1)".Trim()
        if ($LASTEXITCODE -ne 0 -or $version -notmatch 'bsdtar') { $rejected.Add("${candidate}: not bsdtar (--version says '$version')"); continue }
        if ($version -notmatch 'liblzma') { $rejected.Add("${candidate}: $version, without xz support (liblzma is not listed)"); continue }
        return $candidate
    }
    $seen = if ($rejected.Count -gt 0) { " Found: $($rejected -join '; ')." } else { ' None was found.' }
    throw ('Checking the Linux packages needs bsdtar (libarchive) with xz support: the packages are compressed with xz.' + $seen +
        ' On Windows, tar.exe of current Windows 11 versions has it (its --version lists liblzma; older ones, such as' +
        ' bsdtar 3.5.2, do not); otherwise install bsdtar with xz support, for example from MSYS2 (pacman -S libarchive),' +
        ' and name it with KEYSGATEWAY_BSDTAR (its full path, such as C:\msys64\usr\bin\bsdtar.exe; in a signing build,' +
        ' in a folder that only administrators can change). On Linux, install libarchive-tools (Debian, Ubuntu) or' +
        ' bsdtar (Fedora, RHEL), or name it with KEYSGATEWAY_BSDTAR.')
}

function Invoke-KgBsdTar([string] $Tar, [string[]] $Arguments) {
    $output = & $Tar @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "bsdtar $($Arguments -join ' ') failed (exit code $LASTEXITCODE): $output" }
}

function Get-KgLinuxIcons {
    <#
    .SYNOPSIS
        The icon files of the packages: Name (the file under pack/icons in the build bundle), Source (the logo in assets/) and
        Target (the package path). pack.sh installs the same names (hicolor icon theme: PNG sizes and the scalable SVG).
    #>
    $assets = Join-Path (Get-KgRepoRoot) 'assets'
    $icons = foreach ($size in 16, 24, 32, 48, 128, 512) {
        [pscustomobject]@{ Name = "keysgateway-$size.png"; Source = Join-Path $assets "keysgateway-$size.png"; Target = "usr/share/icons/hicolor/${size}x${size}/apps/keysgateway.png" }
    }
    $icons
    [pscustomobject]@{ Name = 'keysgateway.svg'; Source = Join-Path $assets 'keysgateway.svg'; Target = 'usr/share/icons/hicolor/scalable/apps/keysgateway.svg' }
}

function Get-KgExpectedPayload {
    <#
    .SYNOPSIS
        The files pack.sh puts into both packages, from the local (trusted) inputs: package path (no leading /) ->
        SHA-256, and the directories the packages may contain.
    #>
    param(
        [Parameter(Mandatory)][string] $Stage,
        [Parameter(Mandatory)][string] $MessagesDir
    )
    $files = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    $directories = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $stageFull = [System.IO.Path]::GetFullPath($Stage)
    foreach ($item in Get-ChildItem -LiteralPath $stageFull -Recurse -Force) {
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw "The stage holds the link $($item.FullName); it cannot be checked against the packages." }
        $relative = [System.IO.Path]::GetRelativePath($stageFull, $item.FullName).Replace('\', '/')
        # The moves of pack.sh: build-manifest.env is left out, the documents (the license texts, the notices and the
        # example configuration, as listed in pack.sh) go to usr/share/doc/keysgateway, the
        # user guide (docs/) to usr/share/doc/keysgateway/guide, everything else to opt/keysgateway.
        $target = if ($relative -eq 'build-manifest.env') { $null }
        elseif ($relative -in 'LICENSE.md', 'LICENSE-Commercial-Internal-Server.md', 'LICENSE-Commercial-Public-Server.md', 'THIRD-PARTY-NOTICES.md', 'appsettings.example.json') { "$script:DocRoot/$relative" }
        elseif ($relative -eq 'docs') { "$script:DocRoot/guide" }
        elseif ($relative.StartsWith('docs/')) { "$script:DocRoot/guide/" + $relative.Substring(5) }
        else { "opt/keysgateway/$relative" }
        if (-not $target) { continue }
        if ($item.PSIsContainer) { [void] $directories.Add($target) } else { $files[$target] = Get-KgSha256 $item.FullName }
    }
    $files['usr/lib/systemd/system/keysgateway.service'] = Get-KgSha256 (Join-Path $script:PackRoot 'keysgateway.service')
    $files['usr/bin/keysgateway'] = Get-KgSha256 (Join-Path $script:PackRoot 'keysgateway')
    foreach ($message in Get-ChildItem -LiteralPath $MessagesDir -Filter '*.msg' -File) {
        $files["usr/share/keysgateway/messages/$($message.Name)"] = Get-KgSha256 $message.FullName
    }
    foreach ($icon in Get-KgLinuxIcons) { $files[$icon.Target] = Get-KgSha256 $icon.Source }
    # Every parent of a file is a directory of the packages ('' is the root of the .deb's data.tar).
    foreach ($path in @($files.Keys) + @($script:GeneratedDocs) + @($script:GeneratedDebDocs) + @($directories)) {
        $parent = $path
        while ($parent.Contains('/')) {
            $parent = $parent.Substring(0, $parent.LastIndexOf('/'))
            [void] $directories.Add($parent)
        }
    }
    [void] $directories.Add('')
    return [pscustomobject]@{ Files = $files; Directories = $directories }
}

function ConvertTo-KgPackagePath([string] $Name) {
    # './opt/x', '/opt/x', 'opt/x/' -> 'opt/x'; './' -> ''. A '..' component is refused.
    $path = $Name
    if ($path.StartsWith('./')) { $path = $path.Substring(2) }
    elseif ($path -eq '.') { $path = '' }
    $path = $path.Trim('/')
    if ($path -split '/' -contains '..') { throw "The package holds the entry '$Name', which leaves its root." }
    return $path
}

function Read-KgTarEntries([string] $TarFile) {
    <# The entries of an uncompressed tar: Path, Type, Mode, Uid, Gid, UserName, GroupName (empty in V7 entries), Sha256
       (regular files), LinkName. #>
    $result = [System.Collections.Generic.List[object]]::new()
    $stream = [System.IO.File]::OpenRead($TarFile)
    try {
        $reader = [System.Formats.Tar.TarReader]::new($stream)
        while ($null -ne ($entry = $reader.GetNextEntry())) {
            $hash = $null
            if ($null -ne $entry.DataStream) { $hash = Get-KgStreamSha256 $entry.DataStream }
            $userName = ''; $groupName = ''
            if ($entry -is [System.Formats.Tar.PosixTarEntry]) { $userName = "$($entry.UserName)"; $groupName = "$($entry.GroupName)" }
            $result.Add([pscustomobject]@{
                    Path = ConvertTo-KgPackagePath $entry.Name; Type = "$($entry.EntryType)"; Mode = [int] $entry.Mode
                    Uid = $entry.Uid; Gid = $entry.Gid; UserName = $userName; GroupName = $groupName; Sha256 = $hash; LinkName = $entry.LinkName
                })
        }
    }
    finally { $stream.Dispose() }
    return $result.ToArray()
}

function ConvertTo-KgPlainTar([string] $Tar, [string] $Archive, [string] $Destination) {
    # bsdtar copies the entries of any archive it reads (.rpm payload, data.tar.xz, ...) into an uncompressed tar.
    Invoke-KgBsdTar $Tar @('-c', '-f', $Destination, '--format', 'pax', "@$Archive")
}

function Test-KgPayloadEntries {
    <#
    Compares the file entries of a package with the expected payload. Entries: Path, Type ('Directory' or 'File'),
    Mode (permission bits including set-user-ID, set-group-ID and sticky), Sha256, and Owner ($true when root:root,
    $null when the format carries no owner worth checking). Returns the problems.
    #>
    param($Entries, $Expected, [string[]] $GeneratedDocs)
    $problems = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($entry in $Entries) {
        $path = $entry.Path
        if ($null -ne $entry.Owner -and -not $entry.Owner) { $problems.Add("$path is not owned by root:root") }
        if (($entry.Mode -band 0xE00) -ne 0) { $problems.Add("$path has a set-user-ID, set-group-ID or sticky bit") }
        if ($entry.Type -eq 'Directory') {
            if (-not $Expected.Directories.Contains($path)) { $problems.Add("unexpected directory $path") }
            elseif (($entry.Mode -band 0x1FF) -ne 0x1ED) { $problems.Add("directory $path is not 0755") }
            continue
        }
        if ($entry.Type -ne 'File') { $problems.Add("$path is a $($entry.Type), not a regular file"); continue }
        if (-not $seen.Add($path)) { $problems.Add("$path is in the package twice"); continue }
        $denied = Find-KgDeniedPattern -Name ($path -split '/')[-1]
        if ($denied) { $problems.Add("$path is a denied file (matches $denied)") }
        $wantedMode = if ($script:Executables -contains $path) { 0x1ED } else { 0x1A4 }
        if (($entry.Mode -band 0x1FF) -ne $wantedMode) { $problems.Add(("{0} has mode {1}, not {2}" -f $path, [Convert]::ToString($entry.Mode -band 0x1FF, 8), [Convert]::ToString($wantedMode, 8))) }
        if ($Expected.Files.ContainsKey($path)) {
            if ($entry.Sha256 -ne $Expected.Files[$path]) { $problems.Add("$path differs from the stage") }
        }
        elseif ($GeneratedDocs -notcontains $path) { $problems.Add("unexpected file $path") }
    }
    foreach ($path in $Expected.Files.Keys) {
        if (-not $seen.Contains($path)) { $problems.Add("$path is missing") }
    }
    return $problems.ToArray()
}

function Read-KgDebMembers {
    <#
    Reads the ar archive of a .deb and writes its members into Destination. Returns the member names, which must be
    exactly debian-binary, control.tar[.gz|.xz|.zst] and data.tar[.gz|.xz|.zst], in this order, with nothing after them:
    dpkg reads the first member of a name and other tools the last, so a duplicate or another member is refused.
    #>
    param([string] $Package, [string] $Destination)
    $name = Split-Path -Leaf $Package
    $patterns = @('^debian-binary$', '^control\.tar(\.(gz|xz|zst))?$', '^data\.tar(\.(gz|xz|zst))?$')
    $names = [System.Collections.Generic.List[string]]::new()
    $stream = [System.IO.File]::OpenRead($Package)
    try {
        $magic = [byte[]]::new(8)
        if ($stream.Read($magic, 0, 8) -ne 8 -or [System.Text.Encoding]::ASCII.GetString($magic) -ne "!<arch>`n") { throw "$name is not an ar archive." }
        while ($stream.Position -lt $stream.Length) {
            $header = [byte[]]::new(60)
            if ($stream.Read($header, 0, 60) -ne 60) { throw "$name ends inside an ar member header." }
            $text = [System.Text.Encoding]::ASCII.GetString($header)
            if ($text.Substring(58, 2) -ne "```n") { throw "$name has an invalid ar member header." }
            # GNU ar ends a name with '/', dpkg-deb pads it with spaces.
            $member = $text.Substring(0, 16).TrimEnd(' ')
            if ($member.EndsWith('/')) { $member = $member.Substring(0, $member.Length - 1) }
            $sizeText = $text.Substring(48, 10).Trim()
            if ($sizeText -notmatch '^[0-9]{1,10}$') { throw "$name has an invalid size for the ar member '$member'." }
            $size = [long] $sizeText
            if ($names.Count -ge $patterns.Count -or $member -notmatch $patterns[$names.Count]) {
                throw "$name must hold exactly debian-binary, control.tar.* and data.tar.*, in this order; member $($names.Count + 1) is '$member'."
            }
            if ($size -gt $stream.Length - $stream.Position) { throw "$name ends inside the ar member '$member'." }
            $names.Add($member)
            $out = [System.IO.File]::Create((Join-Path $Destination $member))
            try {
                $buffer = [byte[]]::new(81920)
                $left = $size
                while ($left -gt 0) {
                    $n = $stream.Read($buffer, 0, [int] [Math]::Min($buffer.Length, $left))
                    if ($n -le 0) { throw "$name ends inside the ar member '$member'." }
                    $out.Write($buffer, 0, $n)
                    $left -= $n
                }
            }
            finally { $out.Dispose() }
            # Members start at even offsets; the padding byte is a newline.
            if ($size % 2 -eq 1 -and $stream.Position -lt $stream.Length) { [void] $stream.ReadByte() }
        }
    }
    finally { $stream.Dispose() }
    if ($names.Count -ne $patterns.Count) { throw "$name must hold exactly debian-binary, control.tar.* and data.tar.*; it holds $($names -join ', ')." }
    return $names.ToArray()
}

function Get-KgExpectedControl([string] $PackageVersion, [string] $DebArch, [string] $GuideUrl) {
    # pack/deb/control.in as pack.sh fills it in, as regular expressions per line; Installed-Size and Maintainer may be
    # anything (the builder computes the size; KEYSGATEWAY_PACKAGE_MAINTAINER may name another maintainer).
    $lines = [System.IO.File]::ReadAllText((Join-Path $script:PackRoot 'deb' 'control.in')).TrimEnd("`n").Split("`n")
    return @($lines | ForEach-Object {
            $line = [regex]::Escape($_)
            $line = $line.Replace('@VERSION@', [regex]::Escape("$PackageVersion-1")).Replace('@ARCH@', [regex]::Escape($DebArch))
            $line = $line.Replace('@GUIDE_URL@', [regex]::Escape($GuideUrl)).Replace('@INSTALLED_SIZE@', '[0-9]+').Replace('@MAINTAINER@', '.+')
            "^$line`$"
        })
}

function Test-KgDebControl {
    param([string] $ControlTar, [string] $PackageVersion, [string] $DebArch, [string] $GuideUrl)
    $problems = [System.Collections.Generic.List[string]]::new()
    $entries = @(Read-KgTarEntries $ControlTar)
    $names = @($entries | Where-Object { $_.Type -ne 'Directory' } | ForEach-Object { $_.Path })
    foreach ($name in $names) {
        if ($name -notin @('control', 'md5sums') + $script:DebScripts) { $problems.Add("unexpected control file $name") }
    }
    foreach ($name in @('control', 'md5sums') + $script:DebScripts) {
        if ($names -notcontains $name) { $problems.Add("the control archive lacks $name") }
    }
    foreach ($entry in $entries) {
        # Owned by root as the files of data.tar: dpkg may keep these owners for the maintainer scripts it installs
        # (/var/lib/dpkg/info), and a prerm owned by the service account could be rewritten before root runs it.
        if (-not ($entry.Uid -eq 0 -and $entry.Gid -eq 0 -and $entry.UserName -ceq 'root' -and $entry.GroupName -ceq 'root')) {
            $shown = if ($entry.Path) { $entry.Path } else { './' }
            $problems.Add("control entry $shown is owned by $($entry.Uid):$($entry.Gid) ($($entry.UserName):$($entry.GroupName)), not root:root")
        }
        if ($entry.Type -eq 'Directory') { if ($entry.Path -ne '') { $problems.Add("unexpected control directory $($entry.Path)") }; continue }
        if ($entry.Type -notmatch '^(V7)?RegularFile$') { $problems.Add("control entry $($entry.Path) is a $($entry.Type)"); continue }
        if ($script:DebScripts -contains $entry.Path) {
            if ($entry.Sha256 -ne (Get-KgSha256 (Join-Path $script:PackRoot 'deb' $entry.Path))) { $problems.Add("the maintainer script $($entry.Path) differs from pack/deb/$($entry.Path)") }
            if (($entry.Mode -band 0xFFF) -ne 0x1ED) { $problems.Add("the maintainer script $($entry.Path) is not 0755") }
        }
    }
    # The control file itself, read again for its text.
    $text = $null
    $stream = [System.IO.File]::OpenRead($ControlTar)
    try {
        $reader = [System.Formats.Tar.TarReader]::new($stream)
        while ($null -ne ($entry = $reader.GetNextEntry())) {
            if ((ConvertTo-KgPackagePath $entry.Name) -eq 'control' -and $null -ne $entry.DataStream) {
                $text = [System.IO.StreamReader]::new($entry.DataStream, [System.Text.UTF8Encoding]::new($false)).ReadToEnd()
            }
        }
    }
    finally { $stream.Dispose() }
    if ($null -ne $text) {
        $actual = $text.TrimEnd("`n").Split("`n")
        $expected = Get-KgExpectedControl $PackageVersion $DebArch $GuideUrl
        if ($actual.Count -ne $expected.Count) { $problems.Add("the control file has $($actual.Count) lines, not $($expected.Count)") }
        else {
            for ($i = 0; $i -lt $actual.Count; $i++) {
                if ($actual[$i] -cnotmatch $expected[$i]) { $problems.Add("control line $($i + 1) is '$($actual[$i])'") }
            }
        }
    }
    return $problems.ToArray()
}

function Read-KgRpmHeaders([string] $Path) {
    <# The main header of an rpm (tag -> value: string, string[] or int[]), after the lead and the signature header. #>
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $read = {
            param([long] $Offset, [int] $Count)
            $buffer = [byte[]]::new($Count)
            [void] $stream.Seek($Offset, [System.IO.SeekOrigin]::Begin)
            $done = 0
            while ($done -lt $Count) {
                $n = $stream.Read($buffer, $done, $Count - $done)
                if ($n -le 0) { throw "$Path ends inside an rpm header." }
                $done += $n
            }
            , $buffer
        }
        $u32 = { param([byte[]] $b, [int] $o) [uint32] (([uint32] $b[$o] -shl 24) -bor ([uint32] $b[$o + 1] -shl 16) -bor ([uint32] $b[$o + 2] -shl 8) -bor [uint32] $b[$o + 3]) }
        $lead = & $read 0 96
        if ($lead[0] -ne 0xED -or $lead[1] -ne 0xAB -or $lead[2] -ne 0xEE -or $lead[3] -ne 0xDB) { throw "$Path is not an rpm." }
        $offset = [long] 96
        $header = $null
        foreach ($which in 'signature', 'main') {
            $intro = & $read $offset 16
            if ($intro[0] -ne 0x8E -or $intro[1] -ne 0xAD -or $intro[2] -ne 0xE8 -or $intro[3] -ne 0x01) { throw "$Path has no valid rpm $which header." }
            $count = & $u32 $intro 8
            $size = & $u32 $intro 12
            if ($count -gt 100000 -or $size -gt 256MB) { throw "$Path has an implausible rpm $which header." }
            $index = & $read ($offset + 16) ([int] ($count * 16))
            $store = & $read ($offset + 16 + $count * 16) ([int] $size)
            if ($which -eq 'signature') {
                $offset += 16 + $count * 16 + $size
                $offset += (8 - ($offset % 8)) % 8
                continue
            }
            $header = @{}
            for ($i = 0; $i -lt $count; $i++) {
                $tag = [int] (& $u32 $index ($i * 16))
                $type = [int] (& $u32 $index ($i * 16 + 4))
                $at = [int] (& $u32 $index ($i * 16 + 8))
                $n = [int] (& $u32 $index ($i * 16 + 12))
                $value = switch ($type) {
                    3 { , @(for ($k = 0; $k -lt $n; $k++) { ([int] $store[$at + 2 * $k] -shl 8) -bor [int] $store[$at + 2 * $k + 1] }) }
                    4 { , @(for ($k = 0; $k -lt $n; $k++) { [long] (& $u32 $store ($at + 4 * $k)) }) }
                    { $_ -in 6, 8, 9 } {
                        $strings = [System.Collections.Generic.List[string]]::new()
                        $p = $at
                        $total = if ($type -eq 6) { 1 } else { $n }
                        for ($k = 0; $k -lt $total; $k++) {
                            $end = [Array]::IndexOf($store, [byte] 0, $p)
                            if ($end -lt 0) { throw "$Path has an unterminated string in its rpm header." }
                            $strings.Add([System.Text.Encoding]::UTF8.GetString($store, $p, $end - $p))
                            $p = $end + 1
                        }
                        if ($type -eq 6) { $strings[0] } else { , $strings.ToArray() }
                    }
                    default { $null }
                }
                # rpm and other readers disagree on which of two entries of a tag counts, so the check could read
                # another value than rpm applies.
                if ($header.ContainsKey($tag)) { throw "$Path has the tag $tag twice in its rpm header." }
                $header[$tag] = $value
            }
        }
        return $header
    }
    finally { $stream.Dispose() }
}

function Get-KgSpecScriptlets {
    # The %pre, %post, %preun and %postun bodies of pack/rpm/keysgateway.spec, as rpmbuild stores them (trailing blank
    # lines and spaces removed).
    $lines = [System.IO.File]::ReadAllText((Join-Path $script:PackRoot 'rpm' 'keysgateway.spec')).Split("`n")
    $result = @{}
    $current = $null
    $body = $null
    foreach ($line in $lines + '%end-of-spec') {
        if ($line -match '^%(pre|post|preun|postun|files|changelog|install|build|prep|description|package|check|clean|end-of-spec)\b') {
            if ($current) { $result[$current] = Format-KgScript ($body -join "`n") }
            $current = if ($Matches[1] -in 'pre', 'post', 'preun', 'postun' -and $line.Trim() -eq "%$($Matches[1])") { $Matches[1] } else { $null }
            $body = [System.Collections.Generic.List[string]]::new()
            continue
        }
        if ($current) { $body.Add($line) }
    }
    return $result
}

function Format-KgScript([string] $Text) {
    return (($Text.Replace("`r", '').Split("`n") | ForEach-Object { $_.TrimEnd() }) -join "`n").Trim("`n")
}

function Test-KgRpmHeader {
    param($Header, $PayloadEntries)
    $problems = [System.Collections.Generic.List[string]]::new()
    $tag = $script:RpmTag
    $scripts = Get-KgSpecScriptlets
    foreach ($pair in @(@($tag.PreIn, $tag.PreInProg, 'pre'), @($tag.PostIn, $tag.PostInProg, 'post'), @($tag.PreUn, $tag.PreUnProg, 'preun'), @($tag.PostUn, $tag.PostUnProg, 'postun'))) {
        $actual = $Header[$pair[0]]
        if ($null -eq $actual) { $problems.Add("the rpm has no %$($pair[2]) scriptlet"); continue }
        if ((Format-KgScript $actual) -cne $scripts[$pair[2]]) { $problems.Add("the %$($pair[2]) scriptlet differs from pack/rpm/keysgateway.spec") }
        $program = @($Header[$pair[1]])
        if ($program.Count -ne 1 -or $program[0] -ne '/bin/sh') { $problems.Add("the %$($pair[2]) scriptlet does not run with /bin/sh") }
    }
    foreach ($key in @($Header.Keys | Sort-Object)) {
        if (-not $script:AllowedRpmTags.Contains([int] $key)) { $problems.Add("the rpm has header tag $key, which is not allowed") }
    }
    foreach ($flagTag in 5020, 5021, 5022, 5023) {
        foreach ($flags in @($Header[$flagTag])) {
            if ($null -ne $flags -and ([long] $flags -band (-bnot [long] $script:AllowedScriptFlags)) -ne 0) { $problems.Add("the rpm scriptlet flags (tag $flagTag) are $flags") }
        }
    }
    foreach ($name in @($Header[1047])) {   # Provides names
        if ($null -ne $name -and $name -notmatch $script:ProvideNamePattern) { $problems.Add("the rpm provides '$name'") }
    }
    foreach ($name in @($Header[$tag.RequireName])) {
        if ($name -notin 'glibc', 'libgcc', 'libstdc++', 'openssl-libs', 'zlib', 'shadow-utils', '/bin/sh' -and $name -notlike 'rpmlib(*') {
            $problems.Add("the rpm requires '$name'")
        }
    }
    # The file list rpm installs (and the modes, owners and digests it applies) must be the payload's.
    $baseNames = @($Header[$tag.BaseNames]); $dirNames = @($Header[$tag.DirNames]); $dirIndexes = @($Header[$tag.DirIndexes])
    $modes = @($Header[$tag.FileModes]); $users = @($Header[$tag.FileUserName]); $groups = @($Header[$tag.FileGroupName])
    $digests = @($Header[$tag.FileDigests])
    $algorithm = if ($Header.ContainsKey($tag.FileDigestAlgo)) { @($Header[$tag.FileDigestAlgo])[0] } else { 1 }
    if ($algorithm -ne 8) { $problems.Add("the rpm file digests are not SHA-256 (algorithm $algorithm)") }
    $count = $baseNames.Count
    foreach ($list in $dirIndexes, $modes, $users, $groups, $digests) {
        if ($list.Count -ne $count) { $problems.Add('the rpm file lists in the header differ in length'); return , @($problems.ToArray(), @()) }
    }
    $payload = @{}
    foreach ($entry in $PayloadEntries) { $payload[$entry.Path] = $entry }
    $headerEntries = for ($i = 0; $i -lt $count; $i++) {
        $path = ConvertTo-KgPackagePath ($dirNames[$dirIndexes[$i]] + $baseNames[$i])
        $mode = [int] $modes[$i]
        $type = switch ($mode -band 0xF000) { 0x4000 { 'Directory' } 0x8000 { 'File' } default { 'other' } }
        if ($users[$i] -ne 'root' -or $groups[$i] -ne 'root') { $problems.Add("$path is owned by $($users[$i]):$($groups[$i]) in the rpm header") }
        if ($type -eq 'File') {
            if (-not $payload.ContainsKey($path)) { $problems.Add("$path is in the rpm header but not in its payload") }
            elseif ($payload[$path].Sha256 -ne $digests[$i]) { $problems.Add("the rpm header digest of $path differs from its payload") }
        }
        [pscustomobject]@{ Path = $path; Type = $type; Mode = $mode -band 0xFFF; Sha256 = $digests[$i]; Owner = $null }
    }
    foreach ($path in $payload.Keys) {
        if ($payload[$path].Type -eq 'File' -and -not @($headerEntries | Where-Object { $_.Path -ceq $path })) { $problems.Add("$path is in the rpm payload but not in its header") }
    }
    return , @($problems.ToArray(), @($headerEntries))
}

function Assert-KgPackagePayload {
    <#
    .SYNOPSIS
        Throws unless the package (.deb or .rpm) holds exactly the expected payload and maintainer scripts.
    #>
    param(
        [Parameter(Mandatory)][string] $Package,
        [Parameter(Mandatory)] $Expected,
        [Parameter(Mandatory)][string] $Version,
        # The online guide named in the .deb's control file (Get-KgGuideUrl).
        [Parameter(Mandatory)][string] $GuideUrl,
        [Parameter(Mandatory)][string] $WorkDir
    )
    $tar = Get-KgBsdTar
    $name = Split-Path -Leaf $Package
    $work = Join-Path $WorkDir ('payload-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $work | Out-Null
    $problems = [System.Collections.Generic.List[string]]::new()
    try {
        if ($name -like '*.deb') {
            # The ar archive is read here, not by bsdtar: dpkg uses the first member of a name and bsdtar -x would keep
            # the last, so a duplicate could make the check read other contents than dpkg installs.
            $members = Join-Path $work 'ar'
            New-Item -ItemType Directory -Path $members | Out-Null
            $found = @(Read-KgDebMembers -Package $Package -Destination $members)
            $data = @($found[2]); $control = @($found[1])
            if ([System.IO.File]::ReadAllText((Join-Path $members 'debian-binary')) -ne "2.0`n") { $problems.Add('debian-binary is not 2.0') }
            $dataTar = Join-Path $work 'data.tar'
            ConvertTo-KgPlainTar $tar (Join-Path $members $data[0]) $dataTar
            # dpkg applies the owner names when they exist on the target system and the numbers only otherwise, so both
            # must say root: uid 0 named after the service account would install as that account.
            $entries = @(Read-KgTarEntries $dataTar | ForEach-Object {
                    [pscustomobject]@{
                        Path = $_.Path; Mode = $_.Mode; Sha256 = $_.Sha256
                        Owner = ($_.Uid -eq 0 -and $_.Gid -eq 0 -and $_.UserName -ceq 'root' -and $_.GroupName -ceq 'root')
                        Type = if ($_.Type -eq 'Directory') { 'Directory' } elseif ($_.Type -match '^(V7)?RegularFile$') { 'File' } else { $_.Type }
                    }
                })
            foreach ($p in Test-KgPayloadEntries $entries $Expected ($script:GeneratedDocs + $script:GeneratedDebDocs)) { $problems.Add($p) }
            $controlTar = Join-Path $work 'control.tar'
            ConvertTo-KgPlainTar $tar (Join-Path $members $control[0]) $controlTar
            $debArch = if ($name -match '_(amd64|arm64)\.deb$') { $Matches[1] } else { throw "$name has no known architecture." }
            $packageVersion = $Version.Replace('-', '~')
            foreach ($p in Test-KgDebControl $controlTar $packageVersion $debArch $GuideUrl) { $problems.Add($p) }
        }
        elseif ($name -like '*.rpm') {
            $header = Read-KgRpmHeaders $Package
            $payloadTar = Join-Path $work 'payload.tar'
            ConvertTo-KgPlainTar $tar $Package $payloadTar
            # The payload's cpio owners are not what rpm applies (the header's are), so only its contents count.
            $payload = @(Read-KgTarEntries $payloadTar | ForEach-Object {
                    [pscustomobject]@{
                        Path = $_.Path; Mode = $_.Mode; Sha256 = $_.Sha256; Owner = $null
                        Type = if ($_.Type -eq 'Directory') { 'Directory' } elseif ($_.Type -match '^(V7)?RegularFile$') { 'File' } else { $_.Type }
                    }
                })
            foreach ($p in Test-KgPayloadEntries $payload $Expected $script:GeneratedDocs) { $problems.Add($p) }
            $headerResult = Test-KgRpmHeader $header $payload
            foreach ($p in $headerResult[0]) { $problems.Add($p) }
            # The modes rpm applies come from the header.
            foreach ($p in Test-KgPayloadEntries $headerResult[1] $Expected $script:GeneratedDocs) { $problems.Add("rpm header: $p") }
        }
        else { throw "$name is neither a .deb nor an .rpm." }
    }
    finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
    if ($problems.Count -gt 0) {
        $shown = @($problems | Select-Object -First 20)
        throw "$name does not match the stage it was made from; it is not signed. $($problems.Count) problem(s): $($shown -join '; ')"
    }
    Write-Host "ok   $name matches the stage ($($Expected.Files.Count) files, maintainer scripts)"
}

# The installer scripts of the bundle (and of the builder's script check), and the bundle's name for the licence checker.
$script:InstallerScripts = @('install.sh', 'uninstall.sh', 'lib/messages.sh', 'lib/log.sh')
$script:BundleLicenseCheck = 'bin/keysgateway-license-check'

function Copy-KgInstallerScripts {
    <# .SYNOPSIS Copies install.sh, uninstall.sh and lib/ of setup/Linux into Destination; they must have LF line endings. #>
    param([Parameter(Mandatory)][string] $Destination)
    New-Item -ItemType Directory -Path (Join-Path $Destination 'lib') -Force | Out-Null
    foreach ($name in $script:InstallerScripts) {
        $source = Join-Path $PSScriptRoot $name
        if ([System.IO.File]::ReadAllText($source).Contains("`r")) { throw "$source has CR line endings (setup/Linux needs LF)." }
        Copy-Item -LiteralPath $source -Destination (Join-Path $Destination $name)
    }
}

function New-KgInstallerBundle {
    <#
    .SYNOPSIS
        Writes <PackagesDir>/<Name>.tar.gz, the Linux installer bundle, and returns its path.
    .DESCRIPTION
        The bundle holds install.sh, uninstall.sh, lib/, messages/, licenses/ (the texts install.sh shows before the
        package is installed), the packages (with their .asc signatures, if any), bin/keysgateway-license-check (the
        licence checker of the same build, a Linux executable; install.sh runs it before the package is installed) and
        SHA256SUMS over the packages and the checker. Directories and the executables (install.sh, uninstall.sh, the
        checker) are 0755, everything else 0644, owner root. A file with a denied name (Get-KgDeniedPatterns) fails it.
    #>
    param(
        [Parameter(Mandatory)][string] $Name,
        [Parameter(Mandatory)][string[]] $Packages,
        [Parameter(Mandatory)][string] $LicenseCheck,
        [Parameter(Mandatory)][string] $PackagesDir,
        [Parameter(Mandatory)][string] $WorkDir
    )
    if (-not (Test-Path -LiteralPath $LicenseCheck -PathType Leaf)) { throw "The installer bundle $Name needs the licence checker '$LicenseCheck'." }
    $magic = [byte[]]::new(4)
    $stream = [System.IO.File]::OpenRead($LicenseCheck)
    try { $read = $stream.Read($magic, 0, 4) } finally { $stream.Dispose() }
    if ($read -ne 4 -or $magic[0] -ne 0x7F -or $magic[1] -ne 0x45 -or $magic[2] -ne 0x4C -or $magic[3] -ne 0x46) {
        throw "The licence checker '$LicenseCheck' for $Name is not a Linux (ELF) executable."
    }
    $parent = Join-Path $WorkDir "bundle-$Name"
    if (Test-Path -LiteralPath $parent) { Remove-Item -LiteralPath $parent -Recurse -Force }
    $dir = Join-Path $parent $Name
    try {
        Copy-KgInstallerScripts -Destination $dir
        [void] (Export-ShellMessages -OutDir $dir)
        [void] (Export-KgLicenseTexts -Destination (Join-Path $dir 'licenses'))
        $sums = [System.Text.StringBuilder]::new()
        foreach ($source in $Packages) {
            if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "The installer bundle $Name needs $source." }
            $package = Split-Path -Leaf $source
            Copy-Item -LiteralPath $source -Destination $dir
            if (Test-Path -LiteralPath "$source.asc") { Copy-Item -LiteralPath "$source.asc" -Destination $dir }
            [void] $sums.Append("$((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant())  $package`n")
        }
        $checkerTarget = Join-Path $dir $script:BundleLicenseCheck
        New-Item -ItemType Directory -Path (Split-Path -Parent $checkerTarget) -Force | Out-Null
        Copy-Item -LiteralPath $LicenseCheck -Destination $checkerTarget
        [void] $sums.Append("$((Get-FileHash -LiteralPath $checkerTarget -Algorithm SHA256).Hash.ToLowerInvariant())  $script:BundleLicenseCheck`n")
        [System.IO.File]::WriteAllText((Join-Path $dir 'SHA256SUMS'), $sums.ToString(), [System.Text.UTF8Encoding]::new($false))
        Assert-KgNoDeniedFiles -Path $dir -What "The installer bundle $Name"
        $archive = Join-Path $PackagesDir "$Name.tar.gz"
        New-KgTarGz -Source $dir -Destination $archive -RootName $Name -ExecutableNames @('install.sh', 'uninstall.sh', (Split-Path -Leaf $script:BundleLicenseCheck))
    }
    finally { Remove-Item -LiteralPath $parent -Recurse -Force -ErrorAction SilentlyContinue }
    return $archive
}

Export-ModuleMember -Function Get-KgLinuxIcons, Get-KgExpectedPayload, Assert-KgPackagePayload, Get-KgBsdTar, Read-KgRpmHeaders, Get-KgSpecScriptlets,
    Copy-KgInstallerScripts, New-KgInstallerBundle
