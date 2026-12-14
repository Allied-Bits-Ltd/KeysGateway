#Requires -Version 7.3
<#
.SYNOPSIS
    Tests the Linux packages and install.sh / uninstall.sh in systemd containers (Ubuntu 24.04, Debian 12, Rocky 9).
.DESCRIPTION
    For each distribution an image with systemd is built (on first use; tagged with a hash of its Dockerfile), a
    privileged container is started with systemd as PID 1, the two installer bundles and setup/test/linux-package-test.sh
    are copied in, and the test script runs as root (see that script for the scenarios and for the "container
    substitute" that replaces LoadCredential=, which does not work in docker containers). The container is removed
    afterwards unless -KeepContainers is given. The containers need network access for the package manager.

    Run the builds first, both with -Packages linux for the architecture under test:
      pwsh setup/build.ps1 -Targets linux-x64 -Packages linux -DockerContext <name> -ArtifactsDir <dir N>
      pwsh setup/build.ps1 -Targets linux-x64 -Packages linux -DockerContext <name> -ArtifactsDir <dir N+1> -VersionOverride <higher version> -SkipSigning
    The output of each container is written to <ArtifactsDir>/logs/linux-test-<distribution>-<arch>.log.
.PARAMETER ArtifactsDir
    The artifacts directory of build N. Default: <repository>/artifacts.
.PARAMETER NextArtifactsDir
    The artifacts directory of build N+1 (a higher version, for the upgrade tests).
.PARAMETER DockerContext
    The Docker context of the engine that runs the containers.
.PARAMETER DockerHost
    Instead of -DockerContext: a Docker host URI (docker -H), for example ssh://user@host.
.PARAMETER Arch
    x64 (default) or arm64; must match the engine's architecture.
.PARAMETER Distributions
    Any of ubuntu-24.04, debian-12, rocky-9, as a list or comma separated (default: all three).
.PARAMETER ScriptsFromSource
    Test install.sh, uninstall.sh and lib/ from setup/Linux instead of the ones in the bundles.
.PARAMETER KeepContainers
    Keep the containers (stopped containers are not removed) for inspection.
#>
[CmdletBinding()]
param(
    [string] $ArtifactsDir,
    [Parameter(Mandatory)][string] $NextArtifactsDir,
    [string] $DockerContext,
    [string] $DockerHost,
    [ValidateSet('x64', 'arm64')][string] $Arch = 'x64',
    [string[]] $Distributions = @('ubuntu-24.04', 'debian-12', 'rocky-9'),
    [switch] $ScriptsFromSource,
    [switch] $KeepContainers
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..' 'Common' 'KgBuild.psm1') -Force

$repo = Get-KgRepoRoot
# 'a,b' from pwsh -File arrives as one string.
$Distributions = @($Distributions | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($d in $Distributions) {
    if ($d -notin 'ubuntu-24.04', 'debian-12', 'rocky-9') { throw "'$d' is not one of ubuntu-24.04, debian-12, rocky-9." }
}
if (-not $ArtifactsDir) { $ArtifactsDir = Join-Path $repo 'artifacts' }
$ArtifactsDir = [System.IO.Path]::GetFullPath($ArtifactsDir)
$NextArtifactsDir = [System.IO.Path]::GetFullPath($NextArtifactsDir)
if ($DockerContext -and $DockerHost) { throw 'Give -DockerContext or -DockerHost, not both.' }
if ($DockerContext -and $DockerContext -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]*$') { throw "'$DockerContext' is not a valid Docker context name." }
if ($DockerHost -and $DockerHost -notmatch '^(ssh|tcp|unix|npipe)://[A-Za-z0-9@._:/-]+$') { throw "'$DockerHost' is not a valid Docker host URI." }

$docker = $env:KEYSGATEWAY_DOCKER
if (-not $docker) {
    $command = Get-Command docker -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $command) { throw 'The Docker CLI was not found (put docker on PATH or set KEYSGATEWAY_DOCKER).' }
    $docker = $command.Source
}
function Get-DockerArguments([string[]] $Arguments) {
    if ($DockerContext) { return @('--context', $DockerContext) + $Arguments }
    if ($DockerHost) { return @('-H', $DockerHost) + $Arguments }
    return $Arguments
}
function Invoke-Docker([string[]] $Arguments) { Invoke-KgNative -File $docker -Arguments (Get-DockerArguments $Arguments) }

function Find-Installer([string] $Dir) {
    $found = @(Get-ChildItem -LiteralPath (Join-Path $Dir 'packages') -Filter "keysgateway-*-linux-$Arch-installer.tar.gz" -File -ErrorAction SilentlyContinue)
    if ($found.Count -ne 1) { throw "Expected one keysgateway-*-linux-$Arch-installer.tar.gz in $Dir/packages (found $($found.Count)); run the build with -Packages linux." }
    return $found[0].FullName
}
$installerN = Find-Installer $ArtifactsDir
$installerN1 = Find-Installer $NextArtifactsDir
if ((Split-Path -Leaf $installerN) -eq (Split-Path -Leaf $installerN1)) { throw 'The two builds have the same version; make build N+1 with -VersionOverride.' }

$engineArch = "$(& $docker @(Get-DockerArguments @('info', '--format', '{{.Architecture}}')))".Trim()
if ($LASTEXITCODE -ne 0) { throw 'docker info failed.' }
$expectedArch = if ($Arch -eq 'x64') { 'x86_64' } else { 'aarch64' }
if ($engineArch -ne $expectedArch) { throw "The Docker engine is $engineArch, but -Arch $Arch needs $expectedArch." }

$apt = @'
ENV container=docker DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus curl ca-certificates procps openssl util-linux
'@
$dockerfiles = [ordered]@{
    'ubuntu-24.04' = "FROM ubuntu:24.04`n$apt"
    'debian-12'    = "FROM debian:12`n$apt"
    'rocky-9'      = "FROM rockylinux:9`nENV container=docker`nRUN dnf -y install systemd procps-ng openssl cpio util-linux findutils gawk && dnf clean all"
}
$tail = "`nSTOPSIGNAL SIGRTMIN+3`nCMD [`"/sbin/init`"]`n"

$logDir = Join-Path $ArtifactsDir 'logs'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$results = [ordered]@{}
foreach ($distribution in $Distributions) {
    Write-Host "=== $distribution ($Arch)"
    $dockerfile = $dockerfiles[$distribution] + $tail
    $hash = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($dockerfile))).Substring(0, 12).ToLowerInvariant()
    $image = "keysgateway-systemd-test:$distribution-$hash"
    & $docker @(Get-DockerArguments @('image', 'inspect', '--format', '{{.Id}}', $image)) *> $null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "> docker build -t $image -"
        $dockerfile | & $docker @(Get-DockerArguments @('build', '--pull', '-t', $image, '-')) 2>&1 | ForEach-Object { Write-Host "$_" }
        if ($LASTEXITCODE -ne 0) { throw "The image $image could not be built." }
    }
    $name = 'kgtest-' + $distribution.Replace('.', '') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $logFile = Join-Path $logDir "linux-test-$distribution-$Arch.log"
    $exitCode = 1
    try {
        Invoke-Docker @('run', '-d', '--name', $name, '--privileged', '--cgroupns=private', '--tmpfs', '/run', '--tmpfs', '/run/lock', $image)
        $ready = $false
        foreach ($i in 1..60) {
            $systemState = "$(& $docker @(Get-DockerArguments @('exec', $name, 'systemctl', 'is-system-running')) 2>$null)".Trim()
            if ($systemState -in 'running', 'degraded') { $ready = $true; break }
            Start-Sleep -Seconds 1
        }
        if (-not $ready) { throw "systemd did not start in $name (state '$systemState')." }
        Invoke-Docker @('exec', $name, 'mkdir', '-p', '/root/kgtest-in/scripts/lib')
        Invoke-Docker @('cp', $installerN, "${name}:/root/kgtest-in/")
        Invoke-Docker @('cp', $installerN1, "${name}:/root/kgtest-in/")
        Invoke-Docker @('cp', (Join-Path $PSScriptRoot 'linux-package-test.sh'), "${name}:/root/kgtest-in/")
        $testArguments = @('exec', '-e', 'KG_TEST_DESTRUCTIVE=1', $name, 'bash', '/root/kgtest-in/linux-package-test.sh',
            "/root/kgtest-in/$(Split-Path -Leaf $installerN)", "/root/kgtest-in/$(Split-Path -Leaf $installerN1)")
        if ($ScriptsFromSource) {
            foreach ($file in 'install.sh', 'uninstall.sh', 'lib/messages.sh', 'lib/log.sh') {
                Invoke-Docker @('cp', (Join-Path $repo 'setup' 'Linux' $file), "${name}:/root/kgtest-in/scripts/$file")
            }
            $testArguments += @('--scripts', '/root/kgtest-in/scripts')
        }
        Write-Host "> docker exec $name linux-package-test.sh (output: $logFile)"
        & $docker @(Get-DockerArguments $testArguments) 2>&1 | Tee-Object -FilePath $logFile | ForEach-Object { Write-Host "$_" }
        $exitCode = $LASTEXITCODE
    }
    catch {
        Write-Host "ERROR: $($_.Exception.Message)"
        $exitCode = 1
    }
    finally {
        if ($KeepContainers) {
            Write-Host "Container kept: $name"
        }
        else {
            & $docker @(Get-DockerArguments @('rm', '-f', $name)) *> $null
        }
    }
    $results[$distribution] = $exitCode
}

Write-Host ''
Write-Host "Linux package tests ($Arch):"
foreach ($distribution in $results.Keys) {
    Write-Host ("  {0,-14} {1}" -f $distribution, $(if ($results[$distribution] -eq 0) { 'PASSED' } else { 'FAILED' }))
}
if (@($results.Values | Where-Object { $_ -ne 0 }).Count -gt 0) { exit 1 }
exit 0
