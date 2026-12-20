#Requires -Version 7.3
<#
.SYNOPSIS
    Makes the Linux packages: keysgateway_<version>-1_<amd64|arm64>.deb and keysgateway-<version>-1.<x86_64|aarch64>.rpm.
.DESCRIPTION
    Called by setup/build.ps1 for -Packages linux. For each Linux runtime identifier the stage (<StageRoot>/<rid>),
    setup/Linux/pack/ and the installer messages (setup/Localization) are bundled into a .tar.gz, which is unpacked and
    packed by pack/pack.sh and checked by pack/validate.sh on a builder:
      container  a container of the image built from setup/Linux/Dockerfile.builder, on the local Docker engine or the
                 one of -DockerContext (the files are copied in and out with docker cp, so a remote engine works). The
                 image packs every architecture. The Docker CLI is KEYSGATEWAY_DOCKER or docker from PATH.
      remote     a build host per architecture over ssh -o BatchMode=yes (key authentication; scp). The host needs
                 bash, tar, dpkg-deb and rpmbuild, optionally lintian, systemd-analyze and shellcheck; no root. The
                 work directory (mktemp -d) is removed afterwards.
    The builder also checks install.sh, uninstall.sh and lib/messages.sh (bash -n, shellcheck when installed).
    The builder is not trusted with what is signed: before anything is signed, every returned package is read here
    (PayloadCheck.psm1, with bsdtar) and compared with SHA-256 hashes computed from the local stage, pack/ and the
    installer messages before the bundle was sent: the same files with the same contents, owners and modes, and the
    maintainer scripts of pack/. A difference fails the build.
    The packages are copied to -PackagesDir, followed by keysgateway-<version>-linux-<x64|arm64>-installer.tar.gz per
    architecture: install.sh, uninstall.sh, lib/, messages/, the .deb and the .rpm (with their .asc signatures when
    signed) and SHA256SUMS over the two packages. Work files are in <ArtifactsDir>/work/linux.

    Signing: when KEYSGATEWAY_SIGN_LINUX_CMD is set, it is called with one directory holding the packages; it must
    sign every .rpm in place and write an ASCII-armored detached signature <file>.asc for every other file. The result
    is verified on the builder against setup/keys/keysgateway-release.asc (rpm -K must say "digests signatures OK";
    gpg --verify for every .asc; KEYSGATEWAY_SIGN_LINUX_KEY names another public key, for tests with a throwaway key
    only, and is refused with -RequireSigning)
    before the files go to -PackagesDir. Without the variable signing is skipped with a
    message (an error with -RequireSigning). -SignChecksums signs and verifies <PackagesDir>/SHA256SUMS the same way
    (SHA256SUMS.asc); build.ps1 calls it after writing the checksums.
    The signing command (a path, or a name found on PATH) is refused when accounts other than SYSTEM, Administrators,
    TrustedInstaller and the current user can change it, and so is a PATH with a folder they can write to (a signing
    script calls gpg by name). It runs in its own folder with NoDefaultCurrentDirectoryInExePath=1. When this packager
    signs, it is a signing build (KEYSGATEWAY_SIGNING_BUILD=1): docker, ssh, scp and bsdtar are run by full paths that
    such accounts cannot change, and the folders the Docker CLI loads its plug-ins from are checked the same way.
#>
[CmdletBinding()]
param(
    [string] $StageRoot,
    [Parameter(Mandatory)][string[]] $Rids,
    [string] $Version,
    [Parameter(Mandatory)][string] $PackagesDir,
    [Parameter(Mandatory)][string] $ArtifactsDir,
    [ValidateSet('container', 'remote')][string] $LinuxBuild = 'container',
    [hashtable] $LinuxBuildHosts = @{},
    [string] $DockerContext,
    [switch] $RequireSigning,
    [switch] $SkipSigning,
    [switch] $SignChecksums
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:SshOptions = @('-o', 'BatchMode=yes')
# ssh gets -n wherever it reads no input: started from a console, the Windows ssh otherwise keeps reading it after the
# remote command has ended and returns only when a key is pressed.

function Get-DockerCommand {
    # A full path, checked in a signing build (Resolve-KgTool), together with the folders the Docker CLI loads its
    # plug-ins from (Assert-KgSafeDockerPlugins).
    $docker = $env:KEYSGATEWAY_DOCKER
    if ($docker) {
        if (-not (Test-Path -LiteralPath $docker -PathType Leaf)) { throw "KEYSGATEWAY_DOCKER names '$docker', which does not exist." }
        $command = Resolve-KgTool -Name ([System.IO.Path]::GetFullPath($docker)) -What 'The Docker CLI (KEYSGATEWAY_DOCKER)'
    }
    else {
        $command = Resolve-KgTool -Name 'docker' -Optional -What 'The Docker CLI'
        if (-not $command) { throw 'The Docker CLI was not found (install it, put docker on PATH or set KEYSGATEWAY_DOCKER), or use -LinuxBuild remote.' }
    }
    if (Test-KgSigningBuild) { Assert-KgSafeDockerPlugins }
    return $command
}

function Get-DockerArguments([string[]] $Arguments) {
    if ($DockerContext) { return @('--context', $DockerContext) + $Arguments }
    return $Arguments
}

function Get-BuilderImage {
    # The image tag carries the Dockerfile's hash, so a changed Dockerfile gives a new image.
    if ($script:BuilderImage) { return $script:BuilderImage }
    $dockerfile = Join-Path $PSScriptRoot 'Dockerfile.builder'
    $hash = (Get-FileHash -LiteralPath $dockerfile -Algorithm SHA256).Hash.Substring(0, 12).ToLowerInvariant()
    $image = "keysgateway-linux-builder:$hash"
    $docker = Get-DockerCommand
    & $docker @(Get-DockerArguments @('image', 'inspect', '--format', '{{.Id}}', $image)) *> $null
    if ($LASTEXITCODE -ne 0) {
        # The build context holds only the Dockerfile (the image needs no files from the repository).
        $context = Join-Path $script:Work 'docker-context'
        if (Test-Path -LiteralPath $context) { Remove-Item -LiteralPath $context -Recurse -Force }
        New-Item -ItemType Directory -Path $context | Out-Null
        Copy-Item -LiteralPath $dockerfile -Destination (Join-Path $context 'Dockerfile')
        Invoke-KgNative -File $docker -Arguments (Get-DockerArguments @('build', '--pull', '-t', $image, $context))
    }
    $script:BuilderImage = $image
    return $image
}

function Invoke-Builder {
    <#
        Runs kgpack/run.sh from the bundle on the builder of an architecture, in a directory where the bundle is
        unpacked. When FetchTo is given, the files the script wrote to out/ are copied there. Throws on failure.
    #>
    param(
        [Parameter(Mandatory)][string] $Arch,
        [Parameter(Mandatory)][string] $Bundle,
        [string] $FetchTo
    )
    if ($LinuxBuild -eq 'container') {
        $docker = Get-DockerCommand
        $image = Get-BuilderImage
        $name = 'kgpack-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        Invoke-KgNative -File $docker -Arguments (Get-DockerArguments @('create', '--name', $name, '--network', 'none', $image,
                'bash', '-c', 'set -eu; tar -xzf /tmp/kgpack.tar.gz; bash kgpack/run.sh'))
        try {
            Invoke-KgNative -File $docker -Arguments (Get-DockerArguments @('cp', $Bundle, "${name}:/tmp/kgpack.tar.gz"))
            Invoke-KgNative -File $docker -Arguments (Get-DockerArguments @('start', '--attach', $name))
            if ($FetchTo) {
                New-Item -ItemType Directory -Path $FetchTo -Force | Out-Null
                Invoke-KgNative -File $docker -Arguments (Get-DockerArguments @('cp', "${name}:/home/builder/out/.", $FetchTo))
            }
        }
        finally {
            & $docker @(Get-DockerArguments @('rm', '-f', $name)) *> $null
        }
        return
    }

    $target = $LinuxBuildHosts[$Arch]
    if (-not $target) { throw "-LinuxBuild remote needs a host for $Arch in -LinuxBuildHosts." }
    if ($target -notmatch '^([A-Za-z0-9._-]+@)?[A-Za-z0-9._-]+$') { throw "'$target' is not a valid [user@]host." }
    # The host may have gone down since the build started: probe it, and wait for the operator if it does not answer.
    Wait-KgSshHost -Hosts @{ $target = "linux-$Arch build host" }
    # ssh and scp by full path, checked in a signing build.
    $ssh = Resolve-KgTool -Name 'ssh' -What 'ssh'
    $scp = Resolve-KgTool -Name 'scp' -What 'scp'
    Write-Host "> ssh $target mktemp -d"
    $remote = "$(& $ssh -n @script:SshOptions $target 'mktemp -d')".Trim()
    if ($LASTEXITCODE -ne 0 -or $remote -notmatch '^/[A-Za-z0-9._/-]+$') { throw "Could not create a work directory on $target ('$remote')." }
    try {
        Invoke-KgNative -File $scp -Arguments ($script:SshOptions + @('-q', $Bundle, "${target}:$remote/kgpack.tar.gz"))
        Invoke-KgNative -File $ssh -Arguments (@('-n') + $script:SshOptions + @($target, "cd '$remote' && tar -xzf kgpack.tar.gz && bash kgpack/run.sh"))
        if ($FetchTo) {
            New-Item -ItemType Directory -Path $FetchTo -Force | Out-Null
            $names = @(& $ssh -n @script:SshOptions $target "cd '$remote/out' && ls -1")
            if ($LASTEXITCODE -ne 0) { throw "Could not list the results on $target." }
            foreach ($file in $names) {
                if ($file -notmatch '^[A-Za-z0-9._~+-]+$') { throw "Unexpected result file name '$file' on $target." }
                Invoke-KgNative -File $scp -Arguments ($script:SshOptions + @('-q', "${target}:$remote/out/$file", (Join-Path $FetchTo $file)))
            }
        }
    }
    finally {
        Write-Host "> ssh $target rm -rf $remote"
        & $ssh -n @script:SshOptions $target "rm -rf -- '$remote'" 2>&1 | ForEach-Object { Write-Host "$_" }
        if ($LASTEXITCODE -ne 0) { Write-Warning "Could not remove $remote on $target." }
    }
}

function New-Bundle {
    # Writes <Directory>/kgpack/run.sh and the pack scripts, and tars <Directory>/kgpack. Returns the .tar.gz path.
    param([string] $Directory, [string] $RunScript)
    $root = Join-Path $Directory 'kgpack'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'pack') -Destination (Join-Path $root 'pack') -Recurse -Force
    foreach ($file in Get-ChildItem -LiteralPath (Join-Path $root 'pack') -Recurse -File) {
        if ([System.IO.File]::ReadAllText($file.FullName).Contains("`r")) { throw "$($file.FullName) has CR line endings (setup/Linux needs LF)." }
    }
    [System.IO.File]::WriteAllText((Join-Path $root 'run.sh'), "set -eu`n$RunScript`n", [System.Text.UTF8Encoding]::new($false))
    $bundle = Join-Path $Directory 'kgpack.tar.gz'
    New-KgTarGz -Source $root -Destination $bundle -RootName 'kgpack' -ExecutableNames @('KeysGateway.Server', 'createdump')
    return $bundle
}

# The installer scripts are checked on the builder next to the packages: bash -n, and shellcheck when installed.
$script:InstallerCheck = @'
for f in kgpack/installer/install.sh kgpack/installer/uninstall.sh kgpack/installer/lib/messages.sh kgpack/installer/lib/log.sh; do bash -n "$f"; done
if command -v shellcheck >/dev/null 2>&1; then
    shellcheck -x -P SCRIPTDIR -s bash kgpack/installer/install.sh kgpack/installer/uninstall.sh kgpack/installer/lib/messages.sh kgpack/installer/lib/log.sh
    echo "ok   shellcheck: install.sh, uninstall.sh, lib/"
else
    echo "SKIPPED: shellcheck is not installed (install.sh, uninstall.sh)"
fi
'@

function Copy-InstallerScripts([string] $Destination) {
    # install.sh, uninstall.sh and lib/ into Destination; they must have LF line endings.
    New-Item -ItemType Directory -Path (Join-Path $Destination 'lib') -Force | Out-Null
    foreach ($name in 'install.sh', 'uninstall.sh', 'lib/messages.sh', 'lib/log.sh') {
        $source = Join-Path $PSScriptRoot $name
        if ([System.IO.File]::ReadAllText($source).Contains("`r")) { throw "$source has CR line endings (setup/Linux needs LF)." }
        Copy-Item -LiteralPath $source -Destination (Join-Path $Destination $name)
    }
}

function New-InstallerBundle {
    <#
        Writes <PackagesDir>/keysgateway-<version>-linux-<x64|arm64>-installer.tar.gz: install.sh, uninstall.sh, lib/,
        messages/, licenses/, the .deb and the .rpm of the architecture (with their signatures, if any) and SHA256SUMS over the
        packages. Returns the path.
    #>
    param([string] $Rid, [string] $PackageVersion, [string] $PackagesDir)
    $arch = $Rid.Split('-')[1]
    $debArch = if ($arch -eq 'x64') { 'amd64' } else { 'arm64' }
    $rpmArch = if ($arch -eq 'x64') { 'x86_64' } else { 'aarch64' }
    $name = "keysgateway-$Version-linux-$arch-installer"
    $parent = Join-Path $script:Work "installer-$Rid"
    if (Test-Path -LiteralPath $parent) { Remove-Item -LiteralPath $parent -Recurse -Force }
    $dir = Join-Path $parent $name
    Copy-InstallerScripts -Destination $dir
    [void] (Export-ShellMessages -OutDir $dir)
    # The license texts that install.sh shows (licenses/<type>.txt): the packages are not installed yet when it asks.
    [void] (Export-KgLicenseTexts -Destination (Join-Path $dir 'licenses'))
    $sums = [System.Text.StringBuilder]::new()
    foreach ($package in "keysgateway_$PackageVersion-1_$debArch.deb", "keysgateway-$PackageVersion-1.$rpmArch.rpm") {
        $source = Join-Path $PackagesDir $package
        if (-not (Test-Path -LiteralPath $source)) { throw "The installer bundle needs $source." }
        Copy-Item -LiteralPath $source -Destination $dir
        if (Test-Path -LiteralPath "$source.asc") { Copy-Item -LiteralPath "$source.asc" -Destination $dir }
        $hash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
        [void] $sums.Append("$hash  $package`n")
    }
    [System.IO.File]::WriteAllText((Join-Path $dir 'SHA256SUMS'), $sums.ToString(), [System.Text.UTF8Encoding]::new($false))
    Assert-KgNoDeniedFiles -Path $dir -What "The installer bundle $name"
    $archive = Join-Path $PackagesDir "$name.tar.gz"
    New-KgTarGz -Source $dir -Destination $archive -RootName $name -ExecutableNames @('install.sh', 'uninstall.sh')
    Remove-Item -LiteralPath $parent -Recurse -Force
    return $archive
}

function Get-SigningCommand {
    # The signing command, or $null when signing is skipped (with a message). Throws when -RequireSigning cannot be met.
    if ($SkipSigning) {
        Write-Host 'Linux packages are not signed (-SkipSigning).'
        return $null
    }
    # A full path, refused when other local accounts can change it; a PATH they can write to is refused as well (a
    # signing script calls gpg by name).
    $command = Get-KgLinuxSigningCommand
    if (-not $command) {
        if ($RequireSigning) { throw 'KEYSGATEWAY_SIGN_LINUX_CMD is not set, and -RequireSigning needs signed Linux packages.' }
        Write-Host 'Linux packages are not signed: KEYSGATEWAY_SIGN_LINUX_CMD is not set.'
        return $null
    }
    Assert-KgSafePath
    $key = Get-ReleaseKeyPath
    if (-not (Test-Path -LiteralPath $key -PathType Leaf)) { throw "The release public key $key is missing; signatures cannot be verified." }
    return $command
}

function Get-ReleaseKeyPath {
    # The public key the signatures are verified against: KEYSGATEWAY_SIGN_LINUX_KEY (a test key, or the key of a
    # fork), else setup/keys/keysgateway-release.asc.
    if ($env:KEYSGATEWAY_SIGN_LINUX_KEY) {
        if ($RequireSigning) {
            throw 'KEYSGATEWAY_SIGN_LINUX_KEY is for tests with a throwaway key only; -RequireSigning verifies against setup/keys/keysgateway-release.asc. Unset the variable.'
        }
        Write-Host "Verifying the signatures against $($env:KEYSGATEWAY_SIGN_LINUX_KEY) (KEYSGATEWAY_SIGN_LINUX_KEY), not the release key."
        return [System.IO.Path]::GetFullPath($env:KEYSGATEWAY_SIGN_LINUX_KEY)
    }
    return [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..' 'keys' 'keysgateway-release.asc'))
}

function Invoke-Signing {
    # Signs the files in Directory with the signing command, then verifies every signature on the builder.
    param([string] $Command, [string] $Directory, [string] $Arch)
    $before = @(Get-ChildItem -LiteralPath $Directory -File | ForEach-Object { $_.Name })
    Write-Host "> KEYSGATEWAY_SIGN_LINUX_CMD $Directory"
    $global:LASTEXITCODE = 0
    # The signer's output is never shown, also not on failure: a signing tool can echo a passphrase, a key file path
    # with its contents or an agent's diagnostics. Only the exit code and the number of lines are reported; run the
    # command by hand to see its messages.
    $output = @(Invoke-KgSigningCommand -Command $Command -Arguments @($Directory))
    $exitCode = $LASTEXITCODE
    $lines = $output.Count
    $output = $null
    if ($exitCode -ne 0) {
        throw "The Linux signing command failed (exit code $exitCode, $lines lines of output not shown; run it by hand to see them)."
    }
    Write-Host "The signing command finished ($lines lines of output not shown)."
    foreach ($name in $before) {
        if ($name -notlike '*.rpm' -and -not (Test-Path -LiteralPath (Join-Path $Directory "$name.asc"))) {
            throw "The signing command wrote no $name.asc."
        }
    }
    $bundleDir = Join-Path $script:Work ('verify-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $signed = Join-Path $bundleDir 'kgpack' 'signed'
    New-Item -ItemType Directory -Path $signed -Force | Out-Null
    Copy-Item -Path (Join-Path $Directory '*') -Destination $signed
    Copy-Item -LiteralPath (Get-ReleaseKeyPath) -Destination (Join-Path $bundleDir 'kgpack' 'release-key.asc')
    $bundle = New-Bundle -Directory $bundleDir -RunScript 'bash kgpack/pack/verify-signatures.sh kgpack/signed kgpack/release-key.asc'
    Invoke-Builder -Arch $Arch -Bundle $bundle
    Remove-Item -LiteralPath $bundleDir -Recurse -Force
}

$savedSigningBuild = $env:KEYSGATEWAY_SIGNING_BUILD
try {
    # When this packager signs, it is a signing build: every program it runs by name is checked (Resolve-KgTool).
    if (-not $SkipSigning -and $env:KEYSGATEWAY_SIGN_LINUX_CMD) { $env:KEYSGATEWAY_SIGNING_BUILD = '1' }
    Import-Module (Join-Path $PSScriptRoot '..' 'Common' 'KgBuild.psm1') -Force
    Import-Module (Join-Path $PSScriptRoot '..' 'Localization' 'SetupMessages.psm1') -Force
    Import-Module (Join-Path $PSScriptRoot 'PayloadCheck.psm1') -Force
    $script:BuilderImage = $null
    $script:Work = Join-Path ([System.IO.Path]::GetFullPath($ArtifactsDir)) 'work' 'linux'
    $packagesFull = [System.IO.Path]::GetFullPath($PackagesDir)
    New-Item -ItemType Directory -Path $script:Work, $packagesFull -Force | Out-Null
    foreach ($rid in $Rids) {
        if ($rid -notin 'linux-x64', 'linux-arm64') { throw "'$rid' is not a Linux runtime identifier." }
    }
    if ($DockerContext -and $DockerContext -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]*$') { throw "'$DockerContext' is not a valid Docker context name." }
    $firstArch = $Rids[0].Split('-')[1]

    if ($SignChecksums) {
        $command = Get-SigningCommand
        if ($command) {
            $sums = Join-Path $packagesFull 'SHA256SUMS'
            if (-not (Test-Path -LiteralPath $sums)) { throw "$sums does not exist." }
            $signDir = Join-Path $script:Work 'sign-checksums'
            if (Test-Path -LiteralPath $signDir) { Remove-Item -LiteralPath $signDir -Recurse -Force }
            New-Item -ItemType Directory -Path $signDir | Out-Null
            Copy-Item -LiteralPath $sums -Destination $signDir
            Invoke-Signing -Command $command -Directory $signDir -Arch $firstArch
            Copy-Item -LiteralPath (Join-Path $signDir 'SHA256SUMS.asc') -Destination $packagesFull -Force
            Write-Host "Signed: $(Join-Path $packagesFull 'SHA256SUMS.asc')"
        }
        $env:KEYSGATEWAY_SIGNING_BUILD = $savedSigningBuild
        exit 0
    }

    if (-not $StageRoot -or -not $Version) { throw '-StageRoot and -Version are required.' }
    Assert-KgVersionText $Version
    if ($Version -match '-.*-') { throw "The version '$Version' has more than one '-'; Linux package versions allow one suffix (1.2.0-rc.1)." }
    $packageVersion = $Version.Replace('-', '~')
    # Fails early when the packages cannot be checked here.
    [void] (Get-KgBsdTar)
    $made = [System.Collections.Generic.List[string]]::new()
    foreach ($rid in $Rids) {
        $arch = $rid.Split('-')[1]
        Write-Host "=== Linux packages for $rid ($LinuxBuild)"
        $stage = Join-Path $StageRoot $rid
        Assert-KgStage -Stage $stage -Rid $rid -Version $Version

        $ridWork = Join-Path $script:Work $rid
        if (Test-Path -LiteralPath $ridWork) { Remove-Item -LiteralPath $ridWork -Recurse -Force }
        $root = Join-Path $ridWork 'kgpack'
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        Copy-Item -LiteralPath $stage -Destination (Join-Path $root 'stage') -Recurse
        $messagesDir = Export-ShellMessages -OutDir $root
        Copy-InstallerScripts -Destination (Join-Path $root 'installer')
        # What the packages must contain, from the local files, before anything is sent to the builder.
        $expected = Get-KgExpectedPayload -Stage $stage -MessagesDir $messagesDir
        $bundle = New-Bundle -Directory $ridWork -RunScript (
            "bash kgpack/pack/pack.sh kgpack/stage '$Version' '$arch' out kgpack/messages`nbash kgpack/pack/validate.sh out`n" +
            $script:InstallerCheck)
        $results = Join-Path $ridWork 'out'
        Invoke-Builder -Arch $arch -Bundle $bundle -FetchTo $results
        Remove-Item -LiteralPath $bundle, $root -Recurse -Force

        $debArch = if ($arch -eq 'x64') { 'amd64' } else { 'arm64' }
        $rpmArch = if ($arch -eq 'x64') { 'x86_64' } else { 'aarch64' }
        foreach ($name in "keysgateway_$packageVersion-1_$debArch.deb", "keysgateway-$packageVersion-1.$rpmArch.rpm") {
            if (-not (Test-Path -LiteralPath (Join-Path $results $name))) { throw "The builder did not return $name." }
            Assert-KgPackagePayload -Package (Join-Path $results $name) -Expected $expected -Version $Version `
                -GuideUrl (Get-KgGuideUrl -Version $Version) -WorkDir $ridWork
            $made.Add((Join-Path $results $name))
        }
    }

    $command = Get-SigningCommand
    if ($command) {
        $signDir = Join-Path $script:Work 'sign'
        if (Test-Path -LiteralPath $signDir) { Remove-Item -LiteralPath $signDir -Recurse -Force }
        New-Item -ItemType Directory -Path $signDir | Out-Null
        foreach ($file in $made) { Copy-Item -LiteralPath $file -Destination $signDir }
        Invoke-Signing -Command $command -Directory $signDir -Arch $firstArch
        $made = @(Get-ChildItem -LiteralPath $signDir -File | ForEach-Object { $_.FullName })
    }
    foreach ($file in $made) {
        Copy-Item -LiteralPath $file -Destination $packagesFull -Force
        Write-Host "Package: $(Join-Path $packagesFull (Split-Path -Leaf $file))"
    }
    foreach ($rid in $Rids) {
        $bundleFile = New-InstallerBundle -Rid $rid -PackageVersion $packageVersion -PackagesDir $packagesFull
        Write-Host "Installer: $bundleFile"
    }
}
catch {
    Write-Host "LINUX PACKAGING FAILED: $($_.Exception.Message)"
    $env:KEYSGATEWAY_SIGNING_BUILD = $savedSigningBuild
    exit 1
}
$env:KEYSGATEWAY_SIGNING_BUILD = $savedSigningBuild
exit 0
