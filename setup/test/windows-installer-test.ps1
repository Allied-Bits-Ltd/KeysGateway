#Requires -Version 7.3
<#
.SYNOPSIS
    Tests the Windows installer (artifacts/packages/KeysGateway-<version>-<rid>-setup.exe); run setup/build.ps1 with
    -Packages windows first.
.DESCRIPTION
    Part 1 (no elevation needed): the unit tests of kg-setup.ps1 with Windows PowerShell 5.1 and PowerShell 7, the
    Windows PowerShell 5.1 parse check of kg-setup.ps1, and the installer files of both architectures. The installer of
    this computer's architecture must exist; a missing installer of the other architecture is reported as a note, unless
    -RequireAllArchitectures is given.
    Part 2 (elevated only; the script refuses to run it otherwise) installs, upgrades and removes the real service on this
    computer, for the runtime identifier of this computer. It refuses to start when KeysGateway is already installed
    (service, uninstall entry, program or ProgramData folder). Scenarios, in order:
      0. planted folders: a configuration file owned by Users, a junction in place of the log folder, a data folder
         that is not empty: setup refuses before copying any file (exit code 7, or non-zero for the data folder,
         which the data page already refuses), nothing is installed, the junction target's ACL is unchanged; an
         installation folder (/DIR) that holds other files: exit code 7, its files and ACL unchanged
      0g. licence keys: /LICENSE=internal without /LICENSEKEYFILE, /LICENSEKEYFILE naming a missing file, and a refused
         key (a corrupted text file): exit code 7, the reason in the log, nothing installed, no license.key
      1. invalid configuration (/CONFIG without certificates) with /PEPPERFILE and /NOFIREWALL: exit code 10, service
         installed but stopped, the validation run and its result in setup.log, the given pepper installed, no
         firewall rule; the noncommercial license installs without a key; then uninstall with /PURGECONFIG:
         configuration and logs deleted, data kept
      2. fresh silent install with /CONFIG (a Development configuration), /DATADIR, /DIR (with a space) and /NOSTART
         (service privileges reduced to SeChangeNotifyPrivilege and SeCreateGlobalPrivilege, firewall rule for the
         Domain and Private profiles only):
         exit 0, service not started; then started: running as NT SERVICE\KeysGateway with delayed start and restart
         on failure, /health/live 200, ACLs exact on the installation, root, config, data and log folders (Users read
         on the installation folder only), pepper file present, firewall rule for the network ports, Event Log
         source, development key in the service environment; neither the pepper nor the development key in setup.log,
         the setup logs, %TEMP%, C:\Windows\Temp or any process command line seen during the installer runs
      2b. a silent upgrade to build N+1 with /LICENSE=internal whose installed license.key does not cover the build
         (a corrupted file stands in for it): exit code 7 before anything changes (version, binaries, service, key)
      3. upgrade to build N+1 while running, with /FIREWALLPUBLIC: configuration, pepper and data kept, still running,
         the firewall rule covers the Public profile too
      4. service stopped and disabled by the administrator, upgrade to build N+2 switching to the noncommercial license
         while a license.key is installed: still stopped and disabled, the firewall rule still covers the Public profile
         (kept from the installation), the key renamed to license.key.old (silent: no question)
      5. service enabled and started again, repair (same version): still running, configuration unchanged
      6. repair with /LANG=de: the setup log shows the German texts
      7. silent uninstall: service, firewall rule, Event Log source and binaries gone; configuration, data and logs kept;
         the deleted development key is reported (message DevelopmentKeyRemoved), its value is in no log
      8. reinstall over the kept configuration (kept unchanged), then uninstall with /PURGECONFIG: configuration and
         logs deleted, data kept
      9. only with -LicenseKeyFile: fresh install with /LICENSE=<-LicenseKeyType> and /LICENSEKEYFILE: exit code 0, the
         key stored as license.key with the configuration folder's ACL, its text in no log; a silent upgrade keeps it;
         then uninstall with /PURGECONFIG. Skipped (and reported) without the parameter.
    Everything the test created is removed at the end. Builds N+1 and N+2 are made with build.ps1 -VersionOverride.
.PARAMETER ArtifactsDir
    The artifacts directory of the build under test. Default: <repository>/artifacts. A folder with only packages/
    (a build made on another computer) works too: the stage is then taken from the XCOPY package of the same build.
.PARAMETER UnitOnly
    Only part 1 (no elevation needed).
.PARAMETER RequireAllArchitectures
    Fail part 1 when the installer of any architecture (win-x64, win-arm64) is missing, not only that of this computer.
    Use it for a release build; without it, a build of one architecture (build.ps1 -Targets win-x64) passes part 1.
.PARAMETER KeepWork
    Keep the work folder (logs of every installer run) for inspection.
.PARAMETER LicenseKeyFile
    A licence key signed by the production signer that covers this build (scenario 9). Without it, scenario 9 is skipped;
    the refusal scenarios run always.
.PARAMETER LicenseKeyType
    The licence type of -LicenseKeyFile: internal (default) or public.
#>
[CmdletBinding()]
param(
    [string] $ArtifactsDir,
    [switch] $UnitOnly,
    [switch] $RequireAllArchitectures,
    [switch] $KeepWork,
    [string] $LicenseKeyFile,
    [ValidateSet('internal', 'public')][string] $LicenseKeyType = 'internal'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..' 'Common' 'KgBuild.psm1') -Force

$repo = Get-KgRepoRoot
if (-not $ArtifactsDir) { $ArtifactsDir = Join-Path $repo 'artifacts' }
$ArtifactsDir = [System.IO.Path]::GetFullPath($ArtifactsDir)
$version = Get-KgVersion
$helper = Join-Path $repo 'setup' 'Windows' 'kg-setup.ps1'
$failures = [System.Collections.Generic.List[string]]::new()

function Check([string] $Name, [bool] $Condition, [string] $Detail = '') {
    if ($Condition) { Write-Host "  ok   $Name" }
    else { Write-Host "  FAIL $Name $Detail"; $script:failures.Add($Name) }
}

function Get-HostRid { return 'win-' + [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant() }

function Exit-WithResult {
    if ($script:unpackRoot) { Remove-Item -LiteralPath $script:unpackRoot -Recurse -Force -ErrorAction SilentlyContinue }
    if ($script:failures.Count -gt 0) {
        Write-Host "Windows installer test FAILED: $($script:failures.Count) check(s): $($script:failures -join '; ')"
        exit 1
    }
    Write-Host 'Windows installer test passed.'
    exit 0
}

# Account name lookups must work: Write-Host in Windows PowerShell 5.1 (the user name of each information record),
# IsInRole, the installer and kg-setup.ps1 (the service account) translate SIDs through LSA. When LsaOpenPolicy fails
# with a resource error (seen in an elevated session), .NET reports it as
# an OutOfMemoryException at the first Write-Host of a child; say what it is instead.
try { [void] [Security.Principal.WindowsIdentity]::GetCurrent().Name }
catch [System.OutOfMemoryException] {
    Write-Host 'Account name lookups (LsaOpenPolicy) fail in this session with a resource error, which .NET reports as'
    Write-Host '"Insufficient memory". Every Write-Host in Windows PowerShell 5.1 and the installer would fail. This is a state'
    Write-Host 'of this Windows session, not a test failure: sign out and in again, or restart the computer, and run the test again.'
    exit 2
}

# ------------------------------------------------------------------------------------------- part 1: no elevation
Write-Host 'Part 1: kg-setup.ps1 and the installer files'
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
& $powershell -NoProfile -Command "[void] [ScriptBlock]::Create([System.IO.File]::ReadAllText('$helper'))" 2>&1 | ForEach-Object { Write-Host "    $_" }
Check 'kg-setup.ps1 parses in Windows PowerShell 5.1' ($LASTEXITCODE -eq 0)
$helperBytes = [System.IO.File]::ReadAllBytes($helper)
Check 'kg-setup.ps1 is UTF-8 with a BOM' ($helperBytes[0] -eq 0xEF -and $helperBytes[1] -eq 0xBB -and $helperBytes[2] -eq 0xBF)
$hostRid = Get-HostRid

# The stage of a runtime identifier: stage/<rid> of a local build, else the XCOPY package of the same build, unpacked
# into a temporary folder (packages built on another computer, such as a signed release, come without the stage).
$script:unpackRoot = $null
function Get-StageDirectory([string] $Rid) {
    $stage = Join-Path $ArtifactsDir 'stage' $Rid
    if (Test-Path -LiteralPath (Join-Path $stage 'build-manifest.json')) { return $stage }
    $zip = Join-Path $ArtifactsDir 'packages' "keysgateway-$version-$Rid.zip"
    if (-not (Test-Path -LiteralPath $zip)) { return $null }
    if (-not $script:unpackRoot) {
        $script:unpackRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('kg-installer-test-stage-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    }
    $target = Join-Path $script:unpackRoot $Rid
    if (-not (Test-Path -LiteralPath $target)) {
        Expand-Archive -LiteralPath $zip -DestinationPath $target
        Write-Host "  note no stage folder for $Rid; using the XCOPY package $zip"
    }
    $inner = Join-Path $target "keysgateway-$version-$Rid"
    if (Test-Path -LiteralPath (Join-Path $inner 'build-manifest.json')) { return $inner }
    return $null
}

$hostStage = Get-StageDirectory $hostRid
$stageExe = if ($hostStage) { Join-Path $hostStage 'KeysGateway.Server.exe' } else { Join-Path $ArtifactsDir 'stage' $hostRid 'KeysGateway.Server.exe' }
$unit = Join-Path $PSScriptRoot 'kg-setup-unit-test.ps1'
& $powershell -NoProfile -ExecutionPolicy Bypass -File $unit -ServerPath $stageExe | ForEach-Object { Write-Host "    $_" }
Check 'kg-setup.ps1 unit tests (Windows PowerShell 5.1)' ($LASTEXITCODE -eq 0)
& (Get-Command pwsh).Source -NoProfile -File $unit -ServerPath $stageExe | ForEach-Object { Write-Host "    $_" }
Check 'kg-setup.ps1 unit tests (PowerShell 7)' ($LASTEXITCODE -eq 0)
foreach ($rid in 'win-x64', 'win-arm64') {
    $setup = Join-Path $ArtifactsDir 'packages' "KeysGateway-$version-$rid-setup.exe"
    if (-not (Test-Path -LiteralPath $setup)) {
        if ($RequireAllArchitectures -or $rid -eq $hostRid) { Check "$rid installer exists" $false $setup }
        else { Write-Host "  note $rid installer not built ($setup); pass -RequireAllArchitectures to require it" }
        continue
    }
    Check "$rid installer exists" $true
    $info = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($setup)
    Check "$rid installer version info is $version" ("$($info.ProductVersion)".Trim().TrimEnd([char] 0) -eq $version) "[$($info.ProductVersion)]"
    $signature = Get-AuthenticodeSignature -LiteralPath $setup
    $stage = Get-StageDirectory $rid
    if (-not $stage) {
        Check "$rid build manifest found" $false "neither stage\$rid nor packages\keysgateway-$version-$rid.zip"
        continue
    }
    $manifest = Get-Content -LiteralPath (Join-Path $stage 'build-manifest.json') -Raw | ConvertFrom-Json
    if ($manifest.signed) { Check "$rid installer is signed (stage signed)" ($signature.Status -eq 'Valid') "$($signature.Status)" }
    else { Write-Host "  note $rid stage unsigned; installer signature: $($signature.Status)" }
}
if ($UnitOnly) { Exit-WithResult }

# ------------------------------------------------------------------------------------------- part 2: elevated
$principal = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host ''
    Write-Host 'Part 2 installs, upgrades and removes the KeysGateway Windows service and must run elevated.'
    Write-Host 'Start PowerShell 7 with "Run as administrator" and run this script again (or pass -UnitOnly for part 1 only).'
    exit 2
}

$programData = $env:ProgramData
$root = Join-Path $programData 'KeysGateway'
$configDir = Join-Path $root 'config'
$logDir = Join-Path $root 'logs'
$dataDir = Join-Path $root 'test-data'
$appDir = Join-Path $env:ProgramFiles 'KeysGateway Test'
$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{417C87F4-638C-4458-B86E-992471C0FF15}_is1'
$serviceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\KeysGateway'
$existing = @()
if (Get-Service -Name KeysGateway -ErrorAction SilentlyContinue) { $existing += 'the KeysGateway service' }
foreach ($p in $uninstallKey, $root, $appDir, (Join-Path $env:ProgramFiles 'KeysGateway')) {
    if (Test-Path -LiteralPath $p) { $existing += $p }
}
if ($existing.Count -gt 0) {
    Write-Host "KeysGateway is already installed or was not cleaned up ($($existing -join ', ')). The test would change it; remove it first."
    exit 2
}
$setupN = Join-Path $ArtifactsDir 'packages' "KeysGateway-$version-$hostRid-setup.exe"
if (-not (Test-Path -LiteralPath $setupN)) { Write-Host "Build the installer first: $setupN is missing."; exit 2 }
if (-not (Test-Path -LiteralPath $stageExe)) { Write-Host "No KeysGateway.Server.exe for $hostRid (stage or XCOPY package): $stageExe"; exit 2 }
if ($LicenseKeyFile) {
    $LicenseKeyFile = [System.IO.Path]::GetFullPath($LicenseKeyFile)
    if (-not (Test-Path -LiteralPath $LicenseKeyFile -PathType Leaf)) { Write-Host "-LicenseKeyFile: $LicenseKeyFile does not exist."; exit 2 }
}

# In the administrator's own temporary folder (not readable by other users).
$work = Join-Path ([System.IO.Path]::GetTempPath()) ('kg-installer-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work | Out-Null
$started = Get-Date
$commandLines = [System.Collections.Generic.HashSet[string]]::new()
$innoLogs = [System.Collections.Generic.List[string]]::new()
$run = 0

function Get-FreePort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Any, 0)
    $listener.Start(); $port = $listener.LocalEndpoint.Port; $listener.Stop()
    return $port
}

function New-TestCertificates([string] $Directory) {
    New-Item -ItemType Directory -Path $Directory -Force | Out-Null
    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=KeysGateway installer test', $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
    $san.AddDnsName('localhost'); $san.AddIpAddress([System.Net.IPAddress]::Loopback)
    $request.CertificateExtensions.Add($san.Build())
    $cert = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(30))
    [System.IO.File]::WriteAllText((Join-Path $Directory 'server.pem'), $cert.ExportCertificatePem())
    [System.IO.File]::WriteAllText((Join-Path $Directory 'server-key.pem'), $rsa.ExportPkcs8PrivateKeyPem())
    $caKey = [System.Security.Cryptography.RSA]::Create(2048)
    $ca = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=KeysGateway installer test CA', $caKey,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $ca.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $caCert = $ca.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(30))
    [System.IO.File]::WriteAllText((Join-Path $Directory 'client-ca.pem'), $caCert.ExportCertificatePem())
}

function Start-CommandLineSampler {
    $stop = Join-Path $work "sampler-stop-$script:run"
    $job = Start-ThreadJob -ArgumentList $stop -ScriptBlock {
        param($StopFile)
        $seen = [System.Collections.Generic.HashSet[string]]::new()
        while (-not (Test-Path -LiteralPath $StopFile)) {
            foreach ($p in (Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)) { if ($p.CommandLine) { [void] $seen.Add($p.CommandLine) } }
            Start-Sleep -Milliseconds 200
        }
        , @($seen)
    }
    return [pscustomobject]@{ Job = $job; Stop = $stop }
}

function Stop-CommandLineSampler($Sampler) {
    Set-Content -LiteralPath $Sampler.Stop -Value 'stop'
    $lines = Receive-Job -Job $Sampler.Job -Wait -AutoRemoveJob
    foreach ($l in @($lines)) { if ($l) { [void] $script:commandLines.Add([string] $l) } }
}

function Invoke-Installer([string] $Exe, [string[]] $Arguments, [switch] $WithoutLicense) {
    # Runs setup.exe silently with a log; returns the exit code. A silent installation needs the license type: unless the
    # arguments give /LICENSE= (or -WithoutLicense is set, to test the refusal), the noncommercial license is given.
    if (-not $WithoutLicense -and -not ($Arguments | Where-Object { $_ -like '/LICENSE=*' })) { $Arguments += '/LICENSE=noncommercial' }
    $script:run++
    $log = Join-Path $work "setup-$script:run.log"
    $script:innoLogs.Add($log)
    $all = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$log`"") + $Arguments
    Write-Host "  > $(Split-Path -Leaf $Exe) $($all -join ' ')"
    $sampler = Start-CommandLineSampler
    try { $process = Start-Process -FilePath $Exe -ArgumentList ($all -join ' ') -Wait -PassThru }
    finally { Stop-CommandLineSampler $sampler }
    Write-Host "    exit code $($process.ExitCode); log $log"
    return $process.ExitCode
}

function Invoke-Uninstaller([string[]] $Arguments) {
    $entry = Get-ItemProperty -LiteralPath $uninstallKey -ErrorAction SilentlyContinue
    if (-not $entry) { Write-Host '    no uninstall entry'; return -1 }
    $exe = ($entry.UninstallString -replace '^"([^"]+)".*$', '$1')
    $script:run++
    $log = Join-Path $work "uninstall-$script:run.log"
    $script:innoLogs.Add($log)
    $all = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$log`"") + $Arguments
    Write-Host "  > $(Split-Path -Leaf $exe) $($all -join ' ')"
    $sampler = Start-CommandLineSampler
    try {
        $process = Start-Process -FilePath $exe -ArgumentList ($all -join ' ') -Wait -PassThru
        # The uninstaller runs a copy of itself from %TEMP%; wait until the uninstall entry is gone.
        $deadline = (Get-Date).AddMinutes(5)
        while ((Test-Path -LiteralPath $uninstallKey) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
        Start-Sleep -Seconds 2
    }
    finally { Stop-CommandLineSampler $sampler }
    Write-Host "    exit code $($process.ExitCode); log $log"
    return $process.ExitCode
}

function Get-ServiceFacts {
    $s = Get-CimInstance -ClassName Win32_Service -Filter "Name='KeysGateway'"
    if (-not $s) { return $null }
    $reg = Get-ItemProperty -LiteralPath $serviceKey
    $delayed = $reg.PSObject.Properties['DelayedAutostart'] -and $reg.DelayedAutostart -eq 1
    return [pscustomobject]@{ State = $s.State; StartMode = $s.StartMode; StartName = $s.StartName; PathName = $s.PathName; Delayed = $delayed }
}

function Wait-Health([int] $Port, [int] $Seconds = 60) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $r = Invoke-WebRequest -Uri "http://127.0.0.1:$Port/health/live" -TimeoutSec 3 -SkipHttpErrorCheck
            if ($r.StatusCode -eq 200) { return $true }
        }
        catch { }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Get-ServiceSid { return ([System.Security.Principal.NTAccount]::new('NT SERVICE', 'KeysGateway')).Translate([System.Security.Principal.SecurityIdentifier]).Value }

function Test-NothingInstalled([string] $Name) {
    Check "${Name}: no service" (-not (Get-Service -Name KeysGateway -ErrorAction SilentlyContinue))
    Check "${Name}: no uninstall entry" (-not (Test-Path -LiteralPath $uninstallKey))
    Check "${Name}: no binaries" (-not (Test-Path -LiteralPath (Join-Path $appDir 'KeysGateway.Server.exe')))
}

function Remove-TestFolder([string] $Path) {
    # Removes links first (without following them), then the folder.
    if (-not (Test-Path -LiteralPath $Path)) { return }
    foreach ($d in @(Get-ChildItem -LiteralPath $Path -Recurse -Force -Attributes ReparsePoint -ErrorAction SilentlyContinue)) { & cmd.exe /c rmdir "$($d.FullName)" | Out-Null }
    Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
}

function Test-ExactAcl([string] $Path, [hashtable] $Expected) {
    # $Expected: SID -> FileSystemRights that must be granted, and nothing else. Returns the problems.
    $problems = [System.Collections.Generic.List[string]]::new()
    $acl = Get-Acl -LiteralPath $Path
    if (-not $acl.AreAccessRulesProtected -and -not (Test-Path -LiteralPath $Path -PathType Leaf)) { $problems.Add('inheritance not removed') }
    $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    foreach ($sid in $Expected.Keys) {
        $want = [System.Security.AccessControl.FileSystemRights] $Expected[$sid]
        if (-not ($rules | Where-Object { $_.IdentityReference.Value -eq $sid -and $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band $want) -eq $want })) {
            $problems.Add("$sid lacks $($Expected[$sid])")
        }
    }
    foreach ($r in $rules) {
        $sid = $r.IdentityReference.Value
        if (-not $Expected.ContainsKey($sid)) { $problems.Add("unexpected $sid $($r.AccessControlType) $($r.FileSystemRights)"); continue }
        $allowed = ([System.Security.AccessControl.FileSystemRights] $Expected[$sid]) -bor [System.Security.AccessControl.FileSystemRights]::Synchronize
        if (($r.FileSystemRights -band (-bnot $allowed)) -ne 0) { $problems.Add("$sid has $($r.FileSystemRights)") }
    }
    return , $problems.ToArray()
}

function Find-Secret([string[]] $Secrets, [string[]] $Files) {
    # Returns the files that contain one of the secrets (as ASCII/UTF-8 or UTF-16 text).
    $hits = [System.Collections.Generic.List[string]]::new()
    foreach ($file in $Files) {
        try { $bytes = [System.IO.File]::ReadAllBytes($file) } catch { continue }
        $ascii = [System.Text.Encoding]::Latin1.GetString($bytes)
        $unicode = [System.Text.Encoding]::Unicode.GetString($bytes)
        foreach ($s in $Secrets) { if ($s -and ($ascii.Contains($s) -or $unicode.Contains($s))) { $hits.Add($file); break } }
    }
    return , $hits.ToArray()
}

function Get-FileHashOrNull([string] $Path) { if (Test-Path -LiteralPath $Path) { (Get-FileHash -LiteralPath $Path).Hash } else { $null } }

function Get-LastInnoLog { return [System.Text.Encoding]::Latin1.GetString([System.IO.File]::ReadAllBytes($script:innoLogs[$script:innoLogs.Count - 1])) }

function New-DevelopmentConfig([string] $Path, [hashtable] $Ports, [switch] $WithoutCertificates) {
    $arguments = @('config', 'init', '--out', $Path, '--backend', 'development', '--data-dir', $dataDir, '--acknowledge-single-copy',
        '--pepper-file', (Join-Path $configDir 'secrets\token-pepper'), '--log-file', (Join-Path $logDir 'keysgateway.log'),
        '--kmip-port', "$($Ports.kmip)", '--vault-port', "$($Ports.vault)", '--health-port', "$($Ports.health)")
    if (-not $WithoutCertificates) {
        $arguments += @('--server-cert', 'certs\server.pem', '--server-key', 'certs\server-key.pem', '--client-ca', 'certs\client-ca.pem')
    }
    & $stageExe @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "config init failed for $Path" }
}

$serviceSid = $null
try {
    Write-Host ''
    Write-Host "Part 2: install, upgrade, repair and uninstall ($hostRid, version $version)"
    $ports = @{ kmip = Get-FreePort; vault = Get-FreePort; health = Get-FreePort }
    $validConfig = Join-Path $work 'valid.json'
    $invalidConfig = Join-Path $work 'invalid.json'
    New-DevelopmentConfig $validConfig $ports
    New-DevelopmentConfig $invalidConfig $ports -WithoutCertificates

    # Builds N+1 and N+2 for the upgrades (test-only version override).
    $baseVersion = ($version -split '-')[0]
    $builds = @{}
    foreach ($step in 1, 2) {
        $v = $baseVersion -replace '\d+$', { [string] ([int] $_.Value + $step) }
        $out = Join-Path $work "build-$step"
        Write-Host "  building $v for the upgrade test"
        & pwsh -NoProfile -File (Join-Path $repo 'setup' 'build.ps1') -Targets $hostRid -Packages windows -SkipSigning -VersionOverride $v -ArtifactsDir $out | ForEach-Object { Write-Host "    $_" }
        $builds[$step] = [pscustomobject]@{ Version = $v; Setup = (Join-Path $out 'packages' "KeysGateway-$v-$hostRid-setup.exe") }
        Check "build $v made its installer" (Test-Path -LiteralPath $builds[$step].Setup)
    }
    $common = @("/DIR=`"$appDir`"", "/DATADIR=`"$dataDir`"")

    # ------------------------------------------------------------------ 0. planted folders (any user can create them)
    Write-Host 'Scenario 0a: a configuration file planted by a non-administrator'
    New-Item -ItemType Directory -Path $configDir -Force | Out-Null
    $plantedFile = Join-Path $configDir 'appsettings.json'
    Copy-Item -LiteralPath $validConfig -Destination $plantedFile
    & icacls.exe $plantedFile /setowner '*S-1-5-32-545' | Out-Null
    Check 'planted file is owned by Users (test setup)' ((Get-Acl -LiteralPath $plantedFile).GetOwner([System.Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-32-545')
    $code = Invoke-Installer $setupN ($common + @("/CONFIG=`"$validConfig`""))
    Check 'planted file: setup refuses before installing (exit code 7)' ($code -eq 7) "exit $code"
    Test-NothingInstalled 'planted file'
    Remove-TestFolder $root

    Write-Host 'Scenario 0b: a planted junction'
    $elsewhere = Join-Path $work 'elsewhere'
    New-Item -ItemType Directory -Path $elsewhere, $root -Force | Out-Null
    $aclBefore = (Get-Acl -LiteralPath $elsewhere).Sddl
    & cmd.exe /c mklink /J "$logDir" "$elsewhere" | Out-Null
    $code = Invoke-Installer $setupN ($common + @("/CONFIG=`"$validConfig`""))
    Check 'planted junction: setup refuses before installing (exit code 7)' ($code -eq 7) "exit $code"
    Check 'planted junction: the ACL of the link target is unchanged' ((Get-Acl -LiteralPath $elsewhere).Sddl -eq $aclBefore)
    Check 'planted junction: nothing was written into the link target (no setup.log)' (@(Get-ChildItem -LiteralPath $elsewhere -Force).Count -eq 0)
    Test-NothingInstalled 'planted junction'
    Remove-TestFolder $root

    Write-Host 'Scenario 0c: a data directory that is not empty'
    New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $dataDir 'notes.txt') -Value 'not a database'
    $code = Invoke-Installer $setupN ($common + @("/CONFIG=`"$validConfig`""))
    Check 'non-empty data directory: setup refuses (non-zero exit code)' ($code -ne 0) "exit $code"
    Test-NothingInstalled 'non-empty data directory'
    Remove-TestFolder $root
    Write-Host 'Scenario 0d: a custom data directory below a parent that other users may rename'
    $weakParent = Join-Path $env:SystemDrive ('kg-weak-parent-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $weakParent | Out-Null   # inherits the drive root's ACL (Authenticated Users: modify)
    $code = Invoke-Installer $setupN @("/DIR=`"$appDir`"", "/DATADIR=`"$weakParent\data`"", "/CONFIG=`"$validConfig`"")
    Check 'weak parent: setup refuses before installing (exit code 7)' ($code -eq 7) "exit $code"
    Test-NothingInstalled 'weak parent'
    Check 'weak parent: the data folder was not created' (-not (Test-Path -LiteralPath (Join-Path $weakParent 'data')))
    Remove-TestFolder $weakParent
    Remove-TestFolder $root
    Write-Host 'Scenario 0e: an installation folder that holds other programs (/DIR=C:\Tools)'
    $toolsDir = Join-Path $env:ProgramFiles ('kg-tools-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $toolsDir | Out-Null
    foreach ($f in 'tool.dll', 'tool.json', 'README.md', 'createdump.exe') { Set-Content -LiteralPath (Join-Path $toolsDir $f) -Value 'not KeysGateway' }
    $aclBefore = (Get-Acl -LiteralPath $toolsDir).Sddl
    $code = Invoke-Installer $setupN @("/DIR=`"$toolsDir`"", "/DATADIR=`"$dataDir`"", "/CONFIG=`"$validConfig`"")
    Check 'foreign installation folder: setup refuses before installing (exit code 7)' ($code -eq 7) "exit $code"
    Check 'foreign installation folder: its files are kept' (@(Get-ChildItem -LiteralPath $toolsDir -File).Count -eq 4)
    Check 'foreign installation folder: its ACL is unchanged' ((Get-Acl -LiteralPath $toolsDir).Sddl -eq $aclBefore)
    Check 'foreign installation folder: no service, no uninstall entry' (-not (Get-Service -Name KeysGateway -ErrorAction SilentlyContinue) -and -not (Test-Path -LiteralPath $uninstallKey))
    Remove-TestFolder $toolsDir
    Remove-TestFolder $root
    Write-Host 'Scenario 0f: a silent installation without a license type, and with an unknown one'
    $code = Invoke-Installer $setupN ($common + @("/CONFIG=`"$validConfig`"")) -WithoutLicense
    Check 'no /LICENSE=: setup refuses before installing (exit code 7)' ($code -eq 7) "exit $code"
    Check 'no /LICENSE=: the log says that the license type is missing' ((Get-Content -LiteralPath $innoLogs[$innoLogs.Count - 1] -Raw) -match 'License type refused: none given')
    Test-NothingInstalled 'no license type'
    $code = Invoke-Installer $setupN ($common + @("/CONFIG=`"$validConfig`"", '/LICENSE=bogus'))
    Check '/LICENSE=bogus: setup refuses before installing (exit code 7)' ($code -eq 7) "exit $code"
    Check '/LICENSE=bogus: the log names the value' ((Get-Content -LiteralPath $innoLogs[$innoLogs.Count - 1] -Raw) -match 'License type refused: invalid value bogus')
    Test-NothingInstalled 'unknown license type'
    Remove-TestFolder $root

    Write-Host 'Scenario 0g: Internal Server and Public Server without a valid license key'
    $code = Invoke-Installer $setupN ($common + @("/CONFIG=`"$validConfig`"", '/LICENSE=internal'))
    Check 'internal without /LICENSEKEYFILE: setup refuses before installing (exit code 7)' ($code -eq 7) "exit $code"
    Check 'internal without /LICENSEKEYFILE: the log says that the key is missing' ((Get-LastInnoLog) -match 'License key refused: no key file given')
    Test-NothingInstalled 'internal without a key'
    $missingKey = Join-Path $work 'no-such-license.key'
    $code = Invoke-Installer $setupN ($common + @("/CONFIG=`"$validConfig`"", '/LICENSE=public', "/LICENSEKEYFILE=`"$missingKey`""))
    Check 'missing key file: setup refuses before installing (exit code 7)' ($code -eq 7) "exit $code"
    Check 'missing key file: the log names the file' ((Get-LastInnoLog) -match ('License key refused: the file ' + [regex]::Escape($missingKey) + '.*was not found'))
    Test-NothingInstalled 'missing key file'
    $corruptedKey = Join-Path $work 'corrupted.key'
    [System.IO.File]::WriteAllText($corruptedKey, "This is not a license key.`r`nABCDE-FGHIJ-KLMNO`r`n")
    $code = Invoke-Installer $setupN ($common + @("/CONFIG=`"$validConfig`"", '/LICENSE=internal', "/LICENSEKEYFILE=`"$corruptedKey`""))
    Check 'refused key: setup refuses before installing (exit code 7)' ($code -eq 7) "exit $code"
    Check 'refused key: the log has the checker outcome (corrupted)' ((Get-LastInnoLog) -match 'outcome corrupted')
    Check 'refused key: the key text is not in the log' (-not (Get-LastInnoLog).Contains('ABCDE-FGHIJ'))
    Test-NothingInstalled 'refused key'
    Check 'refused key: no license.key in the configuration folder' (-not (Test-Path -LiteralPath (Join-Path $configDir 'license.key')))
    Remove-TestFolder $root
    # Exit code 11 (configuring failed after the files were copied) has no reliable trigger in this test: the folder
    # checks that could fail already run (and refuse) before any file is copied.

    # ------------------------------------------------------------------ 1. invalid configuration, /PEPPERFILE, /NOFIREWALL
    Write-Host 'Scenario 1: invalid configuration with /PEPPERFILE and /NOFIREWALL'
    $givenPepper = Join-Path $work 'given-pepper'
    & $stageExe pepper create --out $givenPepper | Out-Null
    $code = Invoke-Installer $setupN ($common + @("/CONFIG=`"$invalidConfig`"", "/PEPPERFILE=`"$givenPepper`"", '/NOFIREWALL'))
    Check 'invalid configuration: exit code 10' ($code -eq 10) "exit $code"
    $facts = Get-ServiceFacts
    Check 'invalid configuration: service installed and stopped' ($facts -and $facts.State -eq 'Stopped') "$($facts | ConvertTo-Json -Compress)"
    $setupLog = Join-Path $logDir 'setup.log'
    $logText = if (Test-Path -LiteralPath $setupLog) { Get-Content -LiteralPath $setupLog -Raw } else { '' }
    # The helper's own log markers (not the server's translated text).
    Check 'invalid configuration: setup.log has the validation run and its result' ($logText -match 'config validate' -and $logText -match 'message ConfigInvalid')
    Check '/PEPPERFILE: the given pepper was installed' ((Get-FileHashOrNull (Join-Path $configDir 'secrets\token-pepper')) -eq (Get-FileHashOrNull $givenPepper))
    Check '/NOFIREWALL: no firewall rule' (-not (Get-NetFirewallRule -Name KeysGateway -ErrorAction SilentlyContinue))
    Check 'noncommercial: installed without a license key (no license.key)' ($facts -and -not (Test-Path -LiteralPath (Join-Path $configDir 'license.key')))
    $code = Invoke-Uninstaller @('/PURGECONFIG')
    Check 'uninstall /PURGECONFIG: service removed' (-not (Get-Service -Name KeysGateway -ErrorAction SilentlyContinue))
    Check 'uninstall /PURGECONFIG: configuration deleted' (-not (Test-Path -LiteralPath $configDir))
    Check 'uninstall /PURGECONFIG: logs deleted' (-not (Test-Path -LiteralPath $logDir))
    Check 'uninstall /PURGECONFIG: data directory kept' (Test-Path -LiteralPath $dataDir)
    Remove-Item -LiteralPath $dataDir -Recurse -Force -ErrorAction SilentlyContinue

    # ------------------------------------------------------------------ 2. fresh install
    Write-Host 'Scenario 2: fresh silent install with /NOSTART'
    New-TestCertificates (Join-Path $configDir 'certs')
    # The trial license (no key): Internal Server and Public Server need a production-signed key (scenario 9).
    $code = Invoke-Installer $setupN ($common + @("/CONFIG=`"$validConfig`"", '/NOSTART', '/LICENSE=trial'))
    Check 'fresh install: exit code 0' ($code -eq 0) "exit $code"
    Check 'fresh install: the license type is recorded for the next upgrade' ((Get-Item -LiteralPath $uninstallKey).GetValue('Inno Setup CodeFile: LicenseType') -eq 'trial')
    Check 'fresh install: the installer log names the license type' ((Get-Content -LiteralPath $innoLogs[$innoLogs.Count - 1] -Raw) -match 'License type: trial')
    Check 'fresh install: LICENSE.md and the two commercial licenses are installed' (@('LICENSE.md', 'LICENSE-Commercial-Internal-Server.md', 'LICENSE-Commercial-Public-Server.md' |
            Where-Object { Test-Path -LiteralPath (Join-Path $appDir $_) }).Count -eq 3)
    $serviceSid = Get-ServiceSid
    $facts = Get-ServiceFacts
    Check '/NOSTART: the service was not started' ($facts -and $facts.State -eq 'Stopped') "$($facts.State)"
    Start-Service -Name KeysGateway
    $facts = Get-ServiceFacts
    Check 'service runs' ($facts -and $facts.State -eq 'Running') "$($facts | ConvertTo-Json -Compress)"
    Check 'service account NT SERVICE\KeysGateway' ($facts -and $facts.StartName -eq 'NT SERVICE\KeysGateway') "$($facts.StartName)"
    Check 'automatic start, delayed' ($facts -and $facts.StartMode -eq 'Auto' -and $facts.Delayed)
    $expectedPath = "`"$appDir\KeysGateway.Server.exe`" --contentRoot `"$configDir`""
    Check 'service command line' ($facts -and $facts.PathName -eq $expectedPath) "$($facts.PathName)"
    $sidType = (& sc.exe qsidtype KeysGateway) -join ' '
    Check 'service SID type unrestricted' ($sidType -match 'UNRESTRICTED') $sidType
    $privileges = (& sc.exe qprivs KeysGateway 4096) -join ' '
    Check 'service privileges: SeChangeNotifyPrivilege and SeCreateGlobalPrivilege only' ($privileges -match 'SeChangeNotifyPrivilege' -and
        $privileges -match 'SeCreateGlobalPrivilege' -and ([regex]::Matches($privileges, 'Se[A-Za-z]+Privilege')).Count -eq 2) $privileges
    $failure = (& sc.exe qfailure KeysGateway) -join ' '
    Check 'failure actions restart' ($failure -match 'RESTART' -and $failure -match '86400') $failure
    Check '/health/live is 200' (Wait-Health $ports.health)
    $full = 'FullControl'
    $aclSpec = @{
        $configDir = @{ 'S-1-5-18' = $full; 'S-1-5-32-544' = $full; $serviceSid = 'ReadAndExecute' }
        $dataDir   = @{ 'S-1-5-18' = $full; 'S-1-5-32-544' = $full; $serviceSid = 'Modify' }
        $logDir    = @{ 'S-1-5-18' = $full; 'S-1-5-32-544' = $full; $serviceSid = 'Modify' }
    }
    $aclSpec[$root] = @{ 'S-1-5-18' = $full; 'S-1-5-32-544' = $full; $serviceSid = 'ReadAndExecute' }
    $aclSpec[$appDir] = @{ 'S-1-5-18' = $full; 'S-1-5-32-544' = $full; 'S-1-5-32-545' = 'ReadAndExecute'; $serviceSid = 'ReadAndExecute' }
    foreach ($dir in $aclSpec.Keys) {
        $problems = Test-ExactAcl $dir $aclSpec[$dir]
        Check "ACL of $dir exact (Users read only on the installation folder, absent elsewhere)" ($problems.Count -eq 0) ($problems -join '; ')
        $owner = (Get-Acl -LiteralPath $dir).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        Check "owner of $dir is Administrators" ($owner -eq 'S-1-5-32-544') $owner
    }
    $pepper = Join-Path $configDir 'secrets\token-pepper'
    Check 'pepper file present' (Test-Path -LiteralPath $pepper)
    $problems = Test-ExactAcl $pepper $aclSpec[$configDir]
    Check 'pepper file ACL: SYSTEM, Administrators, service read only' ($problems.Count -eq 0) ($problems -join '; ')
    $rule = Get-NetFirewallRule -Name KeysGateway -ErrorAction SilentlyContinue
    Check 'firewall rule KeysGateway exists, inbound allow' ($rule -and $rule.Direction -eq 'Inbound' -and $rule.Action -eq 'Allow')
    if ($rule) {
        $rulePorts = @(($rule | Get-NetFirewallPortFilter).LocalPort | Sort-Object)
        Check 'firewall rule: the KMIP and Vault ports (not the loopback health port)' (($rulePorts -join ',') -eq ((@($ports.kmip, $ports.vault) | Sort-Object) -join ',')) ($rulePorts -join ',')
        $program = ($rule | Get-NetFirewallApplicationFilter).Program
        Check 'firewall rule: program-scoped' ($program -eq (Join-Path $appDir 'KeysGateway.Server.exe')) $program
        Check 'firewall rule: Domain and Private profiles only (not Public)' ($rule.Profile.ToString() -eq 'Domain, Private') $rule.Profile.ToString()
    }
    Check 'Event Log source KeysGateway registered' ([System.Diagnostics.EventLog]::SourceExists('KeysGateway'))
    $environment = @((Get-ItemProperty -LiteralPath $serviceKey -Name Environment -ErrorAction SilentlyContinue).Environment)
    $devKey = @($environment | Where-Object { $_ -like 'KEYSGATEWAY_DEVELOPMENT_KEY=*' } | ForEach-Object { $_.Substring($_.IndexOf('=') + 1) })
    Check 'development key in the service environment' ($devKey.Count -eq 1 -and ([Convert]::FromBase64String($devKey[0])).Length -eq 32)
    Check 'uninstall entry version' ((Get-ItemProperty -LiteralPath $uninstallKey).DisplayVersion -eq $version)
    Check 'the user guide is installed to docs' (@(Get-ChildItem -LiteralPath (Join-Path $appDir 'docs') -File -Filter '*.md' -ErrorAction SilentlyContinue).Count -eq
        @(Get-ChildItem -LiteralPath (Join-Path $repo 'docs' 'guide') -File -Filter '*.md').Count)
    # Read with GetValue: a missing value (an installer without the guide link) must fail the check, not stop the test.
    $helpLink = (Get-Item -LiteralPath $uninstallKey).GetValue('HelpLink')
    Check 'uninstall entry links to the online guide of this version' ($helpLink -eq (Get-KgGuideUrl -Version $version)) "$helpLink"
    $configHash = Get-FileHashOrNull (Join-Path $configDir 'appsettings.json')
    $pepperHash = Get-FileHashOrNull $pepper
    $dataFiles = @(Get-ChildItem -LiteralPath $dataDir -Recurse -File | ForEach-Object { $_.Name })
    Check 'the service wrote its data directory' ($dataFiles.Count -gt 0)

    # ------------------------------------------------------------------ 2b. installed key does not cover the build
    Write-Host "Scenario 2b: silent upgrade to $($builds[1].Version) with /LICENSE=internal and an installed key that does not cover it"
    $installedKey = Join-Path $configDir 'license.key'
    Copy-Item -LiteralPath $corruptedKey -Destination $installedKey
    $exeHash = Get-FileHashOrNull (Join-Path $appDir 'KeysGateway.Server.exe')
    $keyHash = Get-FileHashOrNull $installedKey
    $code = Invoke-Installer $builds[1].Setup @('/LICENSE=internal')
    Check 'uncovered installed key: setup refuses (exit code 7)' ($code -eq 7) "exit $code"
    Check 'uncovered installed key: the log says why' ((Get-LastInnoLog) -match 'License key refused: the installed key .*does not cover this build')
    Check 'uncovered installed key: the version is unchanged' ((Get-ItemProperty -LiteralPath $uninstallKey).DisplayVersion -eq $version)
    Check 'uncovered installed key: the binaries are unchanged' ((Get-FileHashOrNull (Join-Path $appDir 'KeysGateway.Server.exe')) -eq $exeHash)
    Check 'uncovered installed key: the license type is unchanged' ((Get-Item -LiteralPath $uninstallKey).GetValue('Inno Setup CodeFile: LicenseType') -eq 'trial')
    Check 'uncovered installed key: the key file is unchanged and not renamed' ((Get-FileHashOrNull $installedKey) -eq $keyHash -and -not (Test-Path -LiteralPath "$installedKey.old"))
    $facts = Get-ServiceFacts
    Check 'uncovered installed key: the service still runs' ($facts -and $facts.State -eq 'Running') "$($facts.State)"
    Remove-Item -LiteralPath $installedKey -Force

    # ------------------------------------------------------------------ 3. upgrade while running
    Write-Host "Scenario 3: upgrade to $($builds[1].Version) while running"
    # A page that the newer version does not have (a removed or renamed page) must not stay behind.
    $stalePage = Join-Path $appDir 'docs' 'removed-page.md'
    Set-Content -LiteralPath $stalePage -Value 'a page of an earlier version'
    # No /LICENSE= : the license type of the installed version is kept.
    $code = Invoke-Installer $builds[1].Setup @('/FIREWALLPUBLIC') -WithoutLicense
    Check 'upgrade: exit code 0' ($code -eq 0) "exit $code"
    Check 'upgrade without /LICENSE=: the recorded license type is kept' ((Get-Item -LiteralPath $uninstallKey).GetValue('Inno Setup CodeFile: LicenseType') -eq 'trial')
    $rule = Get-NetFirewallRule -Name KeysGateway -ErrorAction SilentlyContinue
    Check 'upgrade with /FIREWALLPUBLIC: the firewall rule covers the Public profile too' ($rule -and $rule.Profile.ToString() -eq 'Domain, Private, Public') "$(if ($rule) { $rule.Profile })"
    Check 'upgrade: a guide page the new version lacks is removed' (-not (Test-Path -LiteralPath $stalePage))
    Check 'upgrade: the guide is installed' (Test-Path -LiteralPath (Join-Path $appDir 'docs' 'README.md'))
    Check 'upgrade: version' ((Get-ItemProperty -LiteralPath $uninstallKey).DisplayVersion -eq $builds[1].Version)
    Check 'upgrade: configuration unchanged' ((Get-FileHashOrNull (Join-Path $configDir 'appsettings.json')) -eq $configHash)
    Check 'upgrade: pepper unchanged' ((Get-FileHashOrNull $pepper) -eq $pepperHash)
    $after = @(Get-ChildItem -LiteralPath $dataDir -Recurse -File | ForEach-Object { $_.Name })
    Check 'upgrade: data files kept' (@($dataFiles | Where-Object { $after -notcontains $_ }).Count -eq 0)
    $facts = Get-ServiceFacts
    Check 'upgrade: still running, still delayed automatic' ($facts.State -eq 'Running' -and $facts.StartMode -eq 'Auto' -and $facts.Delayed)
    Check 'upgrade: /health/live is 200' (Wait-Health $ports.health)

    # ------------------------------------------------------------------ 4. stopped and disabled
    Write-Host "Scenario 4: stopped and disabled, upgrade to $($builds[2].Version)"
    Stop-Service -Name KeysGateway
    Set-Service -Name KeysGateway -StartupType Disabled
    # /LICENSE= given by Invoke-Installer (noncommercial): a changed license type replaces the recorded one, and an
    # installed key (any file stands in for it) is renamed to license.key.old without a question.
    Copy-Item -LiteralPath $corruptedKey -Destination $installedKey
    $keyHash = Get-FileHashOrNull $installedKey
    $code = Invoke-Installer $builds[2].Setup @()
    Check 'stopped upgrade: exit code 0' ($code -eq 0) "exit $code"
    Check 'switch to noncommercial: license.key renamed to license.key.old' (-not (Test-Path -LiteralPath $installedKey) -and (Get-FileHashOrNull "$installedKey.old") -eq $keyHash)
    $setupLogText = if (Test-Path -LiteralPath $setupLog) { Get-Content -LiteralPath $setupLog -Raw } else { '' }
    Check 'switch to noncommercial: setup.log reports the rename (message LicenseKeyRetired)' ($setupLogText -match 'message LicenseKeyRetired')
    Remove-Item -LiteralPath "$installedKey.old" -Force -ErrorAction SilentlyContinue
    Check 'stopped upgrade: the license type was changed by /LICENSE=' ((Get-Item -LiteralPath $uninstallKey).GetValue('Inno Setup CodeFile: LicenseType') -eq 'noncommercial')
    $facts = Get-ServiceFacts
    Check 'stopped upgrade: still stopped' ($facts.State -eq 'Stopped') $facts.State
    Check 'stopped upgrade: still disabled' ($facts.StartMode -eq 'Disabled') $facts.StartMode
    $rule = Get-NetFirewallRule -Name KeysGateway -ErrorAction SilentlyContinue
    Check 'stopped upgrade: the firewall rule still covers the Public profile' ($rule -and $rule.Profile.ToString() -eq 'Domain, Private, Public') "$(if ($rule) { $rule.Profile })"
    Check 'stopped upgrade: configuration unchanged' ((Get-FileHashOrNull (Join-Path $configDir 'appsettings.json')) -eq $configHash)
    Check 'stopped upgrade: pepper unchanged' ((Get-FileHashOrNull $pepper) -eq $pepperHash)

    # ------------------------------------------------------------------ 5. repair while running
    Write-Host 'Scenario 5: repair while running'
    & sc.exe config KeysGateway start= delayed-auto | Out-Null
    Start-Service -Name KeysGateway
    Check 'service runs again' (Wait-Health $ports.health)
    $code = Invoke-Installer $builds[2].Setup @()
    Check 'repair: exit code 0' ($code -eq 0) "exit $code"
    $facts = Get-ServiceFacts
    Check 'repair: still running' ($facts.State -eq 'Running') $facts.State
    Check 'repair: /health/live is 200' (Wait-Health $ports.health)
    Check 'repair: configuration unchanged' ((Get-FileHashOrNull (Join-Path $configDir 'appsettings.json')) -eq $configHash)
    Check 'repair: pepper unchanged' ((Get-FileHashOrNull $pepper) -eq $pepperHash)

    # ------------------------------------------------------------------ 6. German
    Write-Host 'Scenario 6: repair with /LANG=de'
    $code = Invoke-Installer $builds[2].Setup @('/LANG=de')
    Check 'German repair: exit code 0' ($code -eq 0) "exit $code"
    # Inno Setup writes its log in the ANSI code page; the checked texts are ASCII.
    $innoText = [System.Text.Encoding]::Latin1.GetString([System.IO.File]::ReadAllBytes($innoLogs[$innoLogs.Count - 1]))
    Check 'German repair: the log shows the German texts' ($innoText -match 'Der KeysGateway-Dienst wurde beendet' -and $innoText -match 'Der KeysGateway-Dienst wurde gestartet')
    Check 'German repair: still running' (Wait-Health $ports.health)

    # Secrets: never in the logs, %TEMP% or a command line.
    $secrets = @(([System.IO.File]::ReadAllText($pepper)).Trim()) + $devKey
    $tempFiles = @(foreach ($t in $env:TEMP, (Join-Path $env:SystemRoot 'Temp')) {
            Get-ChildItem -LiteralPath $t -Recurse -File -Force -ErrorAction SilentlyContinue |
                    Where-Object { $_.LastWriteTime -ge $started -and $_.Length -lt 20MB -and -not $_.FullName.StartsWith($work, [StringComparison]::OrdinalIgnoreCase) } |
                    ForEach-Object { $_.FullName }
        })
    $hits = Find-Secret $secrets (@($setupLog) + $innoLogs.ToArray() + @(Get-ChildItem -LiteralPath $logDir -File | ForEach-Object { $_.FullName }))
    Check 'no secret in setup.log or the installer logs' ($hits.Count -eq 0) ($hits -join ', ')
    $hits = Find-Secret $secrets $tempFiles
    Check "no secret in %TEMP% or the Windows Temp folder ($($tempFiles.Count) new files)" ($hits.Count -eq 0) ($hits -join ', ')
    $leaks = @($commandLines | Where-Object { $line = $_; @($secrets | Where-Object { $_ -and $line.Contains($_) }).Count -gt 0 })
    Check "no secret on a process command line ($($commandLines.Count) seen)" ($leaks.Count -eq 0)
    Check 'the installer ran kg-setup.ps1 (command lines were seen)' (@($commandLines | Where-Object { $_ -match 'kg-setup\.ps1' }).Count -gt 0)

    # ------------------------------------------------------------------ 7. uninstall, keep
    Write-Host 'Scenario 7: silent uninstall'
    $code = Invoke-Uninstaller @()
    Check 'uninstall: service removed' (-not (Get-Service -Name KeysGateway -ErrorAction SilentlyContinue))
    Check 'uninstall: firewall rule removed' (-not (Get-NetFirewallRule -Name KeysGateway -ErrorAction SilentlyContinue))
    Check 'uninstall: Event Log source removed' (-not [System.Diagnostics.EventLog]::SourceExists('KeysGateway'))
    Check 'uninstall: binaries removed' (-not (Test-Path -LiteralPath (Join-Path $appDir 'KeysGateway.Server.exe')))
    Check 'uninstall: the user guide removed' (-not (Test-Path -LiteralPath (Join-Path $appDir 'docs')))
    Check 'uninstall: configuration kept' ((Get-FileHashOrNull (Join-Path $configDir 'appsettings.json')) -eq $configHash -and (Get-FileHashOrNull $pepper) -eq $pepperHash)
    Check 'uninstall: data kept' (Test-Path -LiteralPath $dataDir)
    Check 'uninstall: logs kept' (Test-Path -LiteralPath $setupLog)
    $uninstallText = [System.Text.Encoding]::Latin1.GetString([System.IO.File]::ReadAllBytes($innoLogs[$innoLogs.Count - 1]))
    Check 'uninstall: the log names the kept data directory' ($uninstallText.Contains($dataDir))
    $setupLogText = if (Test-Path -LiteralPath $setupLog) { Get-Content -LiteralPath $setupLog -Raw } else { '' }
    Check 'uninstall: setup.log reports the deleted development key (message DevelopmentKeyRemoved)' ($setupLogText -match 'message DevelopmentKeyRemoved: KEYSGATEWAY_DEVELOPMENT_KEY')
    # The uninstaller speaks the language of the last install or repair (German after scenario 6), so the check looks
    # for the variable name, not for the English text; "System.String[]" would mean a nested array in the helper.
    Check 'uninstall: the uninstaller log shows the development key message' ($uninstallText.Contains('KEYSGATEWAY_DEVELOPMENT_KEY') -and -not $uninstallText.Contains('System.String[]'))
    $hits = Find-Secret $devKey (@($setupLog, $innoLogs[$innoLogs.Count - 1]))
    Check 'uninstall: the development key value is in neither log' ($hits.Count -eq 0) ($hits -join ', ')

    # ------------------------------------------------------------------ 8. reinstall, purge
    Write-Host 'Scenario 8: reinstall over the kept configuration, uninstall with /PURGECONFIG'
    $code = Invoke-Installer $builds[2].Setup $common
    # The development key was part of the removed service, so the kept evaluation data may not open: 0 or 10.
    Write-Host "  note reinstall exit code $code (0 = started; 10 = not started)"
    Check 'reinstall: exit code 0 or 10' ($code -in 0, 10) "exit $code"
    Check 'reinstall: configuration and pepper kept' ((Get-FileHashOrNull (Join-Path $configDir 'appsettings.json')) -eq $configHash -and (Get-FileHashOrNull $pepper) -eq $pepperHash)
    $code = Invoke-Uninstaller @('/PURGECONFIG')
    Check 'purge: configuration deleted' (-not (Test-Path -LiteralPath $configDir))
    Check 'purge: logs deleted' (-not (Test-Path -LiteralPath $logDir))
    Check 'purge: data kept' (@(Get-ChildItem -LiteralPath $dataDir -Recurse -File -ErrorAction SilentlyContinue).Count -gt 0)
    Check 'purge: service removed' (-not (Get-Service -Name KeysGateway -ErrorAction SilentlyContinue))

    # ------------------------------------------------------------------ 9. a valid key (production-signed, given by the tester)
    if ($LicenseKeyFile) {
        Write-Host "Scenario 9: fresh install with /LICENSE=$LicenseKeyType and /LICENSEKEYFILE, then an upgrade that keeps the key"
        Remove-Item -LiteralPath $dataDir -Recurse -Force -ErrorAction SilentlyContinue
        New-TestCertificates (Join-Path $configDir 'certs')
        $code = Invoke-Installer $setupN ($common + @("/CONFIG=`"$validConfig`"", '/NOSTART', "/LICENSE=$LicenseKeyType", "/LICENSEKEYFILE=`"$LicenseKeyFile`""))
        Check 'valid key: exit code 0' ($code -eq 0) "exit $code"
        Check 'valid key: the log says that the key was accepted' ((Get-LastInnoLog) -match 'License key accepted')
        Check 'valid key: stored as license.key' ((Get-FileHashOrNull $installedKey) -eq (Get-FileHashOrNull $LicenseKeyFile))
        if (Test-Path -LiteralPath $installedKey) {
            $problems = Test-ExactAcl $installedKey $aclSpec[$configDir]
            Check 'valid key: license.key has the ACL of the configuration folder' ($problems.Count -eq 0) ($problems -join '; ')
            $explicit = @((Get-Acl -LiteralPath $installedKey).GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))
            Check 'valid key: license.key has no explicit access entries' ($explicit.Count -eq 0)
        }
        $code = Invoke-Installer $builds[1].Setup @() -WithoutLicense
        Check 'valid key, upgrade: exit code 0 (the installed key is kept)' ($code -eq 0) "exit $code"
        Check 'valid key, upgrade: license.key unchanged, no license.key.old' ((Get-FileHashOrNull $installedKey) -eq (Get-FileHashOrNull $LicenseKeyFile) -and -not (Test-Path -LiteralPath "$installedKey.old"))
        $keyText = ([System.IO.File]::ReadAllText($LicenseKeyFile)).Trim()
        $keyParts = @($keyText, ($keyText -replace '\s', ''))
        $keyParts += @($keyText -split '\s+' | Where-Object { $_.Length -ge 12 } | Select-Object -First 3)
        $hits = Find-Secret $keyParts (@($setupLog) + $innoLogs.ToArray())
        Check 'valid key: the key text is in no log' ($hits.Count -eq 0) ($hits -join ', ')
        $code = Invoke-Uninstaller @('/PURGECONFIG')
        Check 'valid key: purge deletes the configuration with the key' (-not (Test-Path -LiteralPath $installedKey))
    }
    else {
        Write-Host '  skip scenario 9 (a valid license key): pass -LicenseKeyFile with a production-signed key that covers this build'
    }
}
catch {
    Check "unexpected error: $($_.Exception.Message)" $false $_.ScriptStackTrace
}
finally {
    Write-Host 'Cleanup'
    if (Test-Path -LiteralPath $uninstallKey) { try { [void] (Invoke-Uninstaller @('/PURGECONFIG')) } catch { Write-Host "    $($_.Exception.Message)" } }
    # An uninstaller that failed leaves its entry; remove it so that the next run starts clean.
    if (Test-Path -LiteralPath $uninstallKey) { Remove-Item -LiteralPath $uninstallKey -Recurse -Force -ErrorAction SilentlyContinue }
    if (Get-Service -Name KeysGateway -ErrorAction SilentlyContinue) {
        Stop-Service -Name KeysGateway -Force -ErrorAction SilentlyContinue
        & sc.exe delete KeysGateway | Out-Null
    }
    Get-NetFirewallRule -Name KeysGateway -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    if ([System.Diagnostics.EventLog]::SourceExists('KeysGateway')) { [System.Diagnostics.EventLog]::DeleteEventSource('KeysGateway') }
    foreach ($p in $root, $appDir) { Remove-TestFolder $p }
    if ($KeepWork) { Write-Host "  work folder kept: $work" }
    else { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
Exit-WithResult
