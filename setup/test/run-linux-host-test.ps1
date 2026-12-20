#Requires -Version 7.3
<#
.SYNOPSIS
    Tests the Linux package, install.sh and uninstall.sh on a real systemd host over SSH (setup/test/linux-host-test.sh).
.DESCRIPTION
    Copies the two installer bundles and linux-host-test.sh into a new temporary directory on the host, runs the test
    there and removes the directory again. The test is non-destructive: it refuses to run when anything of KeysGateway
    is already on the host, and removes everything it installed at the end (see the script). The host needs systemd,
    passwordless sudo (sudo -n) for the SSH user, curl, openssl and jq, and SSH key authentication (BatchMode).

    Build the two bundles first, both with -Packages linux for the host's architecture:
      pwsh setup/build.ps1 -Targets linux-x64 -Packages linux -DockerContext <name> -ArtifactsDir <dir N>
      pwsh setup/build.ps1 -Targets linux-x64 -Packages linux -DockerContext <name> -ArtifactsDir <dir N+1> -VersionOverride <higher version> -SkipSigning
    The output is also written to <ArtifactsDir>/logs/linux-host-test-<arch>.log.
.PARAMETER Host
    The SSH destination, user@host (or a host alias from the SSH configuration).
.PARAMETER ArtifactsDir
    The artifacts directory of build N. Default: <repository>/artifacts.
.PARAMETER NextArtifactsDir
    The artifacts directory of build N+1 (a higher version, for the upgrade test).
.PARAMETER Arch
    x64 (default) or arm64; must match the host.
.PARAMETER LicenseKeyFile
    A license key signed for this build, for the cases that need a valid key (LICENSE_KEY_FILE of the script). It is
    copied into the temporary directory on the host and removed with it. Without it those cases are reported as skipped.
.PARAMETER LicenseKeyType
    The license type of that key: internal (default) or public.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][Alias('Host')][string] $Destination,
    [string] $ArtifactsDir,
    [Parameter(Mandatory)][string] $NextArtifactsDir,
    [ValidateSet('x64', 'arm64')][string] $Arch = 'x64',
    [string] $LicenseKeyFile,
    [ValidateSet('internal', 'public')][string] $LicenseKeyType = 'internal'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..' 'Common' 'KgBuild.psm1') -Force

if ($Destination -notmatch '^([A-Za-z0-9._-]+@)?[A-Za-z0-9._-]+$') { throw "'$Destination' is not a valid SSH destination (user@host)." }
$repo = Get-KgRepoRoot
if (-not $ArtifactsDir) { $ArtifactsDir = Join-Path $repo 'artifacts' }
$ArtifactsDir = [System.IO.Path]::GetFullPath($ArtifactsDir)
$NextArtifactsDir = [System.IO.Path]::GetFullPath($NextArtifactsDir)

function Find-Installer([string] $Dir) {
    $found = @(Get-ChildItem -LiteralPath (Join-Path $Dir 'packages') -Filter "keysgateway-*-linux-$Arch-installer.tar.gz" -File -ErrorAction SilentlyContinue)
    if ($found.Count -ne 1) { throw "Expected one keysgateway-*-linux-$Arch-installer.tar.gz in $Dir/packages (found $($found.Count)); run the build with -Packages linux." }
    return $found[0].FullName
}
$installerN = Find-Installer $ArtifactsDir
$installerN1 = Find-Installer $NextArtifactsDir
$script = Join-Path $PSScriptRoot 'linux-host-test.sh'
if ($LicenseKeyFile -and -not (Test-Path -LiteralPath $LicenseKeyFile -PathType Leaf)) { throw "-LicenseKeyFile '$LicenseKeyFile' does not exist." }
$ssh = @('-o', 'BatchMode=yes')

$remote = (& ssh @ssh $Destination 'mktemp -d /tmp/kghost-run.XXXXXX').Trim()
if ($LASTEXITCODE -ne 0 -or $remote -notmatch '^/tmp/kghost-run\.[A-Za-z0-9]+$') { throw "Could not create a temporary directory on $Destination." }
$logs = Join-Path $ArtifactsDir 'logs'
New-Item -ItemType Directory -Force -Path $logs | Out-Null
$log = Join-Path $logs "linux-host-test-$Arch.log"
$exitCode = 1
try {
    & scp @ssh -q $installerN $installerN1 $script "${Destination}:$remote/"
    if ($LASTEXITCODE -ne 0) { throw "Copying the bundles to $Destination failed." }
    $keyVariables = ''
    if ($LicenseKeyFile) {
        # The key goes as a file into the private temporary directory (mktemp -d), never on a command line.
        & scp @ssh -q $LicenseKeyFile "${Destination}:$remote/license.key"
        if ($LASTEXITCODE -ne 0) { throw "Copying the license key to $Destination failed." }
        $keyVariables = "LICENSE_KEY_FILE=$remote/license.key LICENSE_KEY_TYPE=$LicenseKeyType "
    }
    $n = Split-Path -Leaf $installerN
    $n1 = Split-Path -Leaf $installerN1
    & ssh @ssh $Destination "${keyVariables}bash $remote/linux-host-test.sh $remote/$n $remote/$n1" 2>&1 | Tee-Object -FilePath $log
    $exitCode = $LASTEXITCODE
}
finally {
    & ssh @ssh $Destination "rm -rf -- '$remote'" | Out-Null
}
Write-Host "Log: $log"
if ($exitCode -ne 0) { throw "The host test failed (exit $exitCode); see $log." }
