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

    The console units (getty, logind) are masked in the images: the container is privileged, so it sees the host's
    /dev/tty* and would otherwise run a login prompt on the host's console.

    Every docker call has a time limit, so that an engine that is stuck on a container fails the run with a message that
    names the step instead of blocking it. The test itself is limited by -TestTimeoutMinutes. The run refuses to start
    while containers named kgtest-* are running (another run may be active).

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
.PARAMETER LicenseKeyFile
    A license key signed for this build, for the cases that need a valid key (LICENSE_KEY_FILE of the test script; it is
    copied into the container, which is removed afterwards unless -KeepContainers). Without it those cases are skipped.
.PARAMETER LicenseKeyType
    The license type of that key: internal (default) or public.
.PARAMETER TestTimeoutMinutes
    The longest time the test script may run in one container (default 20). When it is exceeded, that distribution
    fails, the end of its log is shown and the run says whether the engine still answers.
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
    [switch] $KeepContainers,
    [ValidateRange(1, 240)][int] $TestTimeoutMinutes = 20,
    [string] $LicenseKeyFile,
    [ValidateSet('internal', 'public')][string] $LicenseKeyType = 'internal'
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
if ($LicenseKeyFile -and -not (Test-Path -LiteralPath $LicenseKeyFile -PathType Leaf)) { throw "-LicenseKeyFile '$LicenseKeyFile' does not exist." }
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

# Runs a program with a time limit and collects its output. On a timeout the process tree is killed.
function Invoke-TimedProcess([string] $File, [string[]] $Arguments, [int] $TimeoutSeconds) {
    $info = [System.Diagnostics.ProcessStartInfo]::new($File)
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.UseShellExecute = $false
    $process = [System.Diagnostics.Process]::Start($info)
    $outputTask = $process.StandardOutput.ReadToEndAsync()
    $errorTask = $process.StandardError.ReadToEndAsync()
    $timedOut = -not $process.WaitForExit($TimeoutSeconds * 1000)
    if ($timedOut) {
        try { $process.Kill($true) } catch { Write-Verbose "Could not kill process $($process.Id): $($_.Exception.Message)" }
        $null = $process.WaitForExit(5000)
    }
    else {
        $process.WaitForExit() # flushes the redirected output
    }
    $output = if ($outputTask.Wait(2000)) { $outputTask.Result } else { '' }
    $errorText = if ($errorTask.Wait(2000)) { $errorTask.Result } else { '' }
    return [pscustomobject]@{ ExitCode = $(if ($timedOut -or -not $process.HasExited) { -1 } else { $process.ExitCode }); Output = $output; Error = $errorText; TimedOut = $timedOut }
}

# Runs the docker CLI with a time limit; a timeout (or, without -AllowFailure, a failure) throws a message that names the step.
function Invoke-DockerTimed([string[]] $Arguments, [int] $TimeoutSeconds, [string] $Step, [switch] $AllowFailure, [switch] $Quiet) {
    if (-not $Quiet) { Write-Host "> docker $($Arguments -join ' ')" }
    $result = Invoke-TimedProcess $docker (Get-DockerArguments $Arguments) $TimeoutSeconds
    if ($result.TimedOut) {
        throw "$Step did not finish within $TimeoutSeconds s (the engine may be stuck on this container; check 'docker inspect' and the engine's log on the host)."
    }
    if ($result.ExitCode -ne 0 -and -not $AllowFailure) { throw "$Step failed (exit $($result.ExitCode)): $($result.Error.Trim())" }
    return $result
}

# Runs the docker CLI and writes its output (standard output and standard error) to the console and to the log file as it
# arrives. The process is killed when it runs longer than the limit.
function Invoke-DockerStreamed([string[]] $Arguments, [string] $LogFile, [int] $TimeoutMinutes) {
    $info = [System.Diagnostics.ProcessStartInfo]::new($docker)
    foreach ($argument in (Get-DockerArguments $Arguments)) { $info.ArgumentList.Add($argument) }
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $info.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $info.UseShellExecute = $false
    $process = [System.Diagnostics.Process]::Start($info)
    $writer = [System.IO.StreamWriter]::new($LogFile, $false, [System.Text.UTF8Encoding]::new($false))
    $writer.AutoFlush = $true
    $timedOut = $false
    try {
        $readers = @($process.StandardOutput, $process.StandardError)
        $pending = @($readers[0].ReadLineAsync(), $readers[1].ReadLineAsync())
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        $killedAt = $null
        while ($null -ne $pending[0] -or $null -ne $pending[1]) {
            $idle = $true
            foreach ($i in 0, 1) {
                if ($null -ne $pending[$i] -and $pending[$i].IsCompleted) {
                    $line = $pending[$i].Result
                    if ($null -eq $line) {
                        $pending[$i] = $null
                    }
                    else {
                        Write-Host $line
                        $writer.WriteLine($line)
                        $pending[$i] = $readers[$i].ReadLineAsync()
                    }
                    $idle = $false
                }
            }
            if (-not $timedOut -and $clock.Elapsed.TotalMinutes -ge $TimeoutMinutes) {
                $timedOut = $true
                $killedAt = $clock.Elapsed
                try { $process.Kill($true) } catch { Write-Verbose "Could not kill process $($process.Id): $($_.Exception.Message)" }
            }
            if ($timedOut -and ($clock.Elapsed - $killedAt).TotalSeconds -gt 10) { break } # the pipes did not close
            if ($idle) { Start-Sleep -Milliseconds 50 }
        }
        $null = $process.WaitForExit(10000)
    }
    finally {
        $writer.Dispose()
    }
    return [pscustomobject]@{ ExitCode = $(if ($timedOut -or -not $process.HasExited) { -1 } else { $process.ExitCode }); TimedOut = $timedOut }
}

# When the engine is reached over ssh, the ssh destination (user@host) and port, else $null. 'docker cp' sends its data
# through a pipe, and the Windows ssh client sends from a pipe at about 1 MB/s (from a file or with scp: 6-25 MB/s), so
# large files are uploaded with scp and copied into the container by the docker CLI on the host itself.
function Get-SshEngine {
    $uri = $DockerHost
    if ($DockerContext) {
        $uri = "$(& $docker @('context', 'inspect', $DockerContext, '--format', '{{.Endpoints.docker.Host}}') 2>$null)".Trim()
    }
    if ($uri -and $uri -match '^ssh://(?<destination>([A-Za-z0-9._-]+@)?[A-Za-z0-9._-]+)(:(?<port>[0-9]{1,5}))?/?$') {
        return [pscustomobject]@{ Destination = $Matches['destination']; Port = $Matches['port'] }
    }
    return $null
}
$sshEngine = Get-SshEngine

# The time allowed for moving files: a minute and five seconds per megabyte.
function Get-CopySeconds([string[]] $Files) {
    $bytes = ($Files | ForEach-Object { (Get-Item -LiteralPath $_).Length } | Measure-Object -Sum).Sum
    return 60 + 5 * [int][math]::Ceiling($bytes / 1MB)
}

# Copies files into a directory of the container (the directory exists).
function Copy-ToContainer([string] $Container, [string[]] $Files, [string] $Directory) {
    if (-not $sshEngine) {
        foreach ($file in $Files) {
            $leaf = Split-Path -Leaf $file
            $null = Invoke-DockerTimed @('cp', $file, "${Container}:$Directory/") (Get-CopySeconds @($file)) "docker cp of $leaf into $Container"
        }
        return
    }
    $destination = $sshEngine.Destination
    $sshArguments = @('-n', '-o', 'BatchMode=yes') + $(if ($sshEngine.Port) { @('-p', $sshEngine.Port) } else { @() })
    $scpArguments = @('-o', 'BatchMode=yes', '-q') + $(if ($sshEngine.Port) { @('-P', $sshEngine.Port) } else { @() })
    # In the home directory, not in /tmp: a snap-packaged Docker cannot read files in /tmp.
    $made = Invoke-TimedProcess 'ssh' ($sshArguments + @($destination, 'mktemp -d "$HOME/kgtest-upload.XXXXXX"')) 30
    $remote = $made.Output.Trim()
    if ($made.TimedOut -or $made.ExitCode -ne 0 -or $remote -notmatch '^/[A-Za-z0-9._/-]+/kgtest-upload\.[A-Za-z0-9]+$') { throw "Could not create a temporary directory on $destination." }
    try {
        $seconds = Get-CopySeconds $Files
        Write-Host "> scp $(($Files | ForEach-Object { Split-Path -Leaf $_ }) -join ' ') ${destination}:$remote/"
        $uploaded = Invoke-TimedProcess 'scp' ($scpArguments + $Files + @("${destination}:$remote/")) $seconds
        if ($uploaded.TimedOut) { throw "Uploading to $destination with scp did not finish within $seconds s." }
        if ($uploaded.ExitCode -ne 0) { throw "Uploading to $destination with scp failed: $($uploaded.Error.Trim())" }
        foreach ($file in $Files) {
            $leaf = Split-Path -Leaf $file
            $fileSeconds = Get-CopySeconds @($file)
            Write-Host "> docker cp $leaf ${Container}:$Directory/ (on $destination)"
            $copied = Invoke-TimedProcess 'ssh' ($sshArguments + @($destination, "docker cp '$remote/$leaf' '${Container}:$Directory/'")) $fileSeconds
            if ($copied.TimedOut) { throw "docker cp of $leaf into $Container on $destination did not finish within $fileSeconds s (the engine may be stuck on this container)." }
            if ($copied.ExitCode -ne 0) { throw "docker cp of $leaf into $Container on $destination failed: $($copied.Error.Trim())" }
        }
    }
    finally {
        $null = Invoke-TimedProcess 'ssh' ($sshArguments + @($destination, "rm -rf -- '$remote'")) 30
    }
}

function Find-Installer([string] $Dir) {
    $found = @(Get-ChildItem -LiteralPath (Join-Path $Dir 'packages') -Filter "keysgateway-*-linux-$Arch-installer.tar.gz" -File -ErrorAction SilentlyContinue)
    if ($found.Count -ne 1) { throw "Expected one keysgateway-*-linux-$Arch-installer.tar.gz in $Dir/packages (found $($found.Count)); run the build with -Packages linux." }
    return $found[0].FullName
}
$installerN = Find-Installer $ArtifactsDir
$installerN1 = Find-Installer $NextArtifactsDir
if ((Split-Path -Leaf $installerN) -eq (Split-Path -Leaf $installerN1)) { throw 'The two builds have the same version; make build N+1 with -VersionOverride.' }

# Preflight: the engine answers, it has the right architecture, and no other run is active.
$engineArch = (Invoke-DockerTimed @('info', '--format', '{{.Architecture}}') 20 'docker info' -Quiet).Output.Trim()
$expectedArch = if ($Arch -eq 'x64') { 'x86_64' } else { 'aarch64' }
if ($engineArch -ne $expectedArch) { throw "The Docker engine is $engineArch, but -Arch $Arch needs $expectedArch." }
$running = @((Invoke-DockerTimed @('ps', '--filter', 'name=kgtest-', '--format', '{{.Names}}') 20 'docker ps' -Quiet).Output -split '\r?\n' | Where-Object { $_ })
if ($running.Count -gt 0) { throw "Test containers are already running ($($running -join ', ')); another run may be active. Remove them with 'docker rm -f' if they are left over." }

# The console units are masked: the container is privileged and sees the host's /dev/tty*, so a getty in it would run a
# login prompt on the host's console (and logind would manage the host's virtual terminals).
$mask = 'RUN systemctl mask getty.target getty@.service console-getty.service container-getty@.service serial-getty@.service systemd-vconsole-setup.service systemd-logind.service'
$apt = @"
ENV container=docker DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus curl ca-certificates procps openssl util-linux
$mask
"@
$dockerfiles = [ordered]@{
    'ubuntu-24.04' = "FROM ubuntu:24.04`n$apt"
    'debian-12'    = "FROM debian:12`n$apt"
    'rocky-9'      = "FROM rockylinux:9`nENV container=docker`nRUN dnf -y install systemd procps-ng openssl cpio util-linux findutils gawk && dnf clean all`n$mask"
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
    $inspected = Invoke-DockerTimed @('image', 'inspect', '--format', '{{.Id}}', $image) 30 "docker image inspect $image" -AllowFailure -Quiet
    if ($inspected.ExitCode -ne 0) {
        Write-Host "> docker build -t $image -"
        $dockerfile | & $docker @(Get-DockerArguments @('build', '--pull', '-t', $image, '-')) 2>&1 | ForEach-Object { Write-Host "$_" }
        if ($LASTEXITCODE -ne 0) { throw "The image $image could not be built." }
    }
    $name = 'kgtest-' + $distribution.Replace('.', '') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $logFile = Join-Path $logDir "linux-test-$distribution-$Arch.log"
    $exitCode = 1
    try {
        $null = Invoke-DockerTimed @('run', '-d', '--name', $name, '--privileged', '--cgroupns=private', '--tmpfs', '/run', '--tmpfs', '/run/lock',
            '--log-driver', 'json-file', '--log-opt', 'max-size=10m', '--stop-timeout', '10', $image) 120 "docker run $name"
        $ready = $false
        $systemState = ''
        foreach ($i in 1..60) {
            $probe = Invoke-DockerTimed @('exec', $name, 'systemctl', 'is-system-running') 15 "systemctl is-system-running in $name" -AllowFailure -Quiet
            $systemState = $probe.Output.Trim()
            if ($systemState -in 'running', 'degraded') { $ready = $true; break }
            Start-Sleep -Seconds 1
        }
        if (-not $ready) { throw "systemd did not start in $name (state '$systemState')." }
        $null = Invoke-DockerTimed @('exec', $name, 'mkdir', '-p', '/root/kgtest-in/scripts/lib') 30 "mkdir in $name"
        Copy-ToContainer $name @($installerN, $installerN1, (Join-Path $PSScriptRoot 'linux-package-test.sh')) '/root/kgtest-in'
        $keyEnvironment = @()
        if ($LicenseKeyFile) {
            $null = Invoke-DockerTimed @('cp', $LicenseKeyFile, "${name}:/root/kgtest-in/license.key") 60 "docker cp of the license key into $name"
            $keyEnvironment = @('-e', 'LICENSE_KEY_FILE=/root/kgtest-in/license.key', '-e', "LICENSE_KEY_TYPE=$LicenseKeyType")
        }
        $testArguments = @('exec', '-e', 'KG_TEST_DESTRUCTIVE=1') + $keyEnvironment + @($name, 'bash', '/root/kgtest-in/linux-package-test.sh',
            "/root/kgtest-in/$(Split-Path -Leaf $installerN)", "/root/kgtest-in/$(Split-Path -Leaf $installerN1)")
        if ($ScriptsFromSource) {
            foreach ($file in 'install.sh', 'uninstall.sh', 'lib/messages.sh', 'lib/log.sh') {
                $null = Invoke-DockerTimed @('cp', (Join-Path $repo 'setup' 'Linux' $file), "${name}:/root/kgtest-in/scripts/$file") 60 "docker cp of $file into $name"
            }
            $testArguments += @('--scripts', '/root/kgtest-in/scripts')
        }
        Write-Host "> docker exec $name linux-package-test.sh (output: $logFile; at most $TestTimeoutMinutes minutes)"
        $run = Invoke-DockerStreamed $testArguments $logFile $TestTimeoutMinutes
        if ($run.TimedOut) {
            Write-Host "ERROR: the test in $name did not finish within $TestTimeoutMinutes minutes. The end of its log:"
            Get-Content -LiteralPath $logFile -Tail 30 | ForEach-Object { Write-Host "  | $_" }
            $state = Invoke-TimedProcess $docker (Get-DockerArguments @('inspect', '--format', '{{.State.Status}}', $name)) 10
            if ($state.TimedOut) {
                Write-Host "docker inspect of $name did not answer within 10 s: the engine is stuck on this container."
            }
            else {
                Write-Host "docker inspect still answers (container state: $($state.Output.Trim())): the test is slow, the engine is not stuck."
            }
            $exitCode = 1
        }
        else {
            $exitCode = $run.ExitCode
        }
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
            $removed = Invoke-TimedProcess $docker (Get-DockerArguments @('rm', '-f', $name)) 60
            if ($removed.TimedOut -or ($removed.ExitCode -ne 0 -and $removed.Error -notmatch 'No such container')) {
                Write-Host "WARNING: could not remove $name; it may still exist (docker rm -f $name)."
            }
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
