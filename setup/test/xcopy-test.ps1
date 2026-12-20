#Requires -Version 7.3
<#
.SYNOPSIS
    Tests the XCOPY packages made by setup/build.ps1 (run the build first).
.DESCRIPTION
    1. Package checks (all four runtime identifiers): names, SHA256SUMS, excluded files absent, no appsettings.json,
       the required files present, tar modes and owner, manifest version equal to Directory.Build.props.
    2. A run test for the host runtime identifier: extract, write a Development configuration with `config init`,
       validate it, start run.cmd / run.sh from another directory, probe /health/live, create a token, call the
       Vault API, stop the server; then build a newer version (-VersionOverride, test only), unpack it over the first
       and check that the configuration and the data survive and that the server starts again.
    3. With -DockerContext: the Linux package is started in an ubuntu:24.04 container on that Docker context and its
       health endpoint is probed from inside the container.
    4. With -DockerContext (unless -SkipImage): the server image (src/KeysGateway.Server/Dockerfile) is built on that
       context with --build-arg RELEASE_DATE (the UTC date of the HEAD commit) and runs `admin help`; a build without
       RELEASE_DATE must fail, saying that RELEASE_DATE is missing.
    The Development key is generated per run and set only in the environment of the processes this script starts.
.PARAMETER ArtifactsDir
    The artifacts directory of the build under test. Default: <repository>/artifacts.
.PARAMETER DockerContext
    Docker context for the Linux container run test. Without it that part is skipped (and reported as skipped).
.PARAMETER SkipUpgrade
    Skip the upgrade test (it needs a second build of the host runtime identifier, which takes a few minutes).
.PARAMETER SkipRun
    Only the package checks.
.PARAMETER DockerImage
    Image for the container test. Default: ubuntu:24.04.
.PARAMETER SkipImage
    With -DockerContext: skip the server image build test.
#>
[CmdletBinding()]
param(
    [string] $ArtifactsDir,
    [string] $DockerContext,
    [switch] $SkipUpgrade,
    [switch] $SkipRun,
    [string] $DockerImage = 'ubuntu:24.04',
    [switch] $SkipImage
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..' 'Common' 'KgBuild.psm1') -Force
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName System.Formats.Tar -ErrorAction SilentlyContinue

$repo = Get-KgRepoRoot
if (-not $ArtifactsDir) { $ArtifactsDir = Join-Path $repo 'artifacts' }
$packages = Join-Path ([System.IO.Path]::GetFullPath($ArtifactsDir)) 'packages'
$version = Get-KgVersion
$failures = [System.Collections.Generic.List[string]]::new()
$skipped = [System.Collections.Generic.List[string]]::new()

function Check([string] $Name, [bool] $Condition, [string] $Detail = '') {
    if ($Condition) { Write-Host "  ok   $Name" }
    else { Write-Host "  FAIL $Name $Detail"; $script:failures.Add($Name) }
}

function Get-HostRid {
    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    $os = if ($IsWindows) { 'win' } else { 'linux' }
    return "$os-$arch"
}

function Get-ArchiveEntries([string] $Path) {
    $entries = [System.Collections.Generic.List[object]]::new()
    if ($Path.EndsWith('.zip')) {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
        try {
            foreach ($e in $zip.Entries) {
                $entries.Add([pscustomobject]@{ Name = $e.FullName; IsDirectory = $e.FullName.EndsWith('/'); Mode = $null; Uid = $null; Gid = $null; Owner = $null })
            }
        }
        finally { $zip.Dispose() }
    }
    else {
        $file = [System.IO.File]::OpenRead($Path)
        try {
            $gzip = [System.IO.Compression.GZipStream]::new($file, [System.IO.Compression.CompressionMode]::Decompress)
            $reader = [System.Formats.Tar.TarReader]::new($gzip)
            while ($null -ne ($e = $reader.GetNextEntry())) {
                $isDir = $e.EntryType -eq [System.Formats.Tar.TarEntryType]::Directory
                $entries.Add([pscustomobject]@{ Name = $e.Name; IsDirectory = $isDir; Mode = [int] $e.Mode; Uid = $e.Uid; Gid = $e.Gid; Owner = "$($e.UserName)/$($e.GroupName)" })
            }
            $reader.Dispose(); $gzip.Dispose()
        }
        finally { $file.Dispose() }
    }
    return $entries
}

function Expand-Package([string] $Path, [string] $Destination) {
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    if ($Path.EndsWith('.zip')) {
        [System.IO.Compression.ZipFile]::ExtractToDirectory($Path, $Destination, $true)
    }
    else {
        $file = [System.IO.File]::OpenRead($Path)
        try {
            $gzip = [System.IO.Compression.GZipStream]::new($file, [System.IO.Compression.CompressionMode]::Decompress)
            [System.Formats.Tar.TarFile]::ExtractToDirectory($gzip, $Destination, $true)
            $gzip.Dispose()
        }
        finally { $file.Dispose() }
    }
}

# ---------------------------------------------------------------- 1. package checks
Write-Host "Package checks ($packages, version $version)"
$sumsFile = Join-Path $packages 'SHA256SUMS'
Check 'SHA256SUMS exists' (Test-Path -LiteralPath $sumsFile)
$sums = @{}
if (Test-Path -LiteralPath $sumsFile) {
    foreach ($line in Get-Content -LiteralPath $sumsFile) {
        if ($line -match '^([0-9a-f]{64})  (.+)$') { $sums[$Matches[2]] = $Matches[1] }
    }
}
$rids = Get-KgRids
foreach ($rid in $rids) {
    $windows = Test-KgWindowsRid $rid
    $name = "keysgateway-$version-$rid" + $(if ($windows) { '.zip' } else { '.tar.gz' })
    $archive = Join-Path $packages $name
    Write-Host " $name"
    Check "$rid package exists" (Test-Path -LiteralPath $archive)
    if (-not (Test-Path -LiteralPath $archive)) { continue }
    Check "$rid listed in SHA256SUMS with the right hash" ($sums.ContainsKey($name) -and $sums[$name] -eq (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant())

    $entries = Get-ArchiveEntries $archive
    $root = "keysgateway-$version-$rid"
    $files = @($entries | Where-Object { -not $_.IsDirectory })
    $leaf = { param($e) ($e.Name.TrimEnd('/') -split '/')[-1] }
    Check "$rid every entry is below $root/" (@($entries | Where-Object { -not ($_.Name -eq "$root/" -or $_.Name -eq $root -or $_.Name.StartsWith("$root/")) }).Count -eq 0)
    Check "$rid no backslash in entry names" (@($entries | Where-Object { $_.Name.Contains('\') }).Count -eq 0)
    Check "$rid no .pdb" (@($files | Where-Object { (& $leaf $_) -like '*.pdb' }).Count -eq 0)
    Check "$rid no documentation .xml" (@($files | Where-Object { (& $leaf $_) -like '*.xml' }).Count -eq 0)
    Check "$rid no web.config" (@($files | Where-Object { (& $leaf $_) -eq 'web.config' }).Count -eq 0)
    Check "$rid no licence checker (it ships only in the installers)" (@($files | Where-Object { (& $leaf $_) -like 'KeysGateway.LicenseCheck*' }).Count -eq 0)
    foreach ($pattern in (Get-KgDeniedPatterns)) {
        Check "$rid no $pattern" (@($files | Where-Object { (& $leaf $_) -like $pattern }).Count -eq 0)
    }
    foreach ($folder in 'data', 'logs') {
        Check "$rid ships an empty $folder/ folder" (@($entries | Where-Object { $_.IsDirectory -and $_.Name.TrimEnd('/') -eq "$root/$folder" }).Count -eq 1 -and
            @($files | Where-Object { $_.Name.StartsWith("$root/$folder/") }).Count -eq 0)
    }
    Check "$rid no appsettings.json (or other appsettings except the example)" (
        @($files | Where-Object { (& $leaf $_) -like 'appsettings*.json' -and $_.Name -ne "$root/config/appsettings.example.json" }).Count -eq 0)
    $required = @('config/appsettings.example.json', 'LICENSE.md', 'LICENSE-Commercial-Internal-Server.md', 'LICENSE-Commercial-Public-Server.md', 'THIRD-PARTY-NOTICES.md', 'README.txt', 'build-manifest.json', 'KeysGateway.Server.dll',
        'docs/README.md', 'docs/installation.md', 'docs/configuration.md') +
        $(if ($windows) { @('run.cmd', 'KeysGateway.Server.exe') } else { @('run.sh', 'KeysGateway.Server') })
    foreach ($r in $required) { Check "$rid contains $r" (@($files | Where-Object { $_.Name -eq "$root/$r" }).Count -eq 1) }
    Check "$rid has no launcher of the other platform" (@($files | Where-Object { $_.Name -eq "$root/" + $(if ($windows) { 'run.sh' } else { 'run.cmd' }) }).Count -eq 0)

    if (-not $windows) {
        $bad = @($entries | Where-Object {
                $expected = if ($_.IsDirectory) { 493 } elseif ((& $leaf $_) -in 'KeysGateway.Server', 'run.sh', 'createdump') { 493 } else { 420 }
                $_.Mode -ne $expected -or $_.Uid -ne 0 -or $_.Gid -ne 0 -or $_.Owner -ne 'root/root'
            })
        Check "$rid tar modes (0755 dirs/executables, 0644 files) and owner root 0/0" ($bad.Count -eq 0) "e.g. $(if ($bad) { $bad[0].Name + ' ' + [Convert]::ToString($bad[0].Mode, 8) })"
    }

    $temp = Join-Path ([System.IO.Path]::GetTempPath()) ('kg-pkg-' + [Guid]::NewGuid().ToString('N'))
    try {
        Expand-Package $archive $temp
        $manifest = Get-Content -LiteralPath (Join-Path $temp $root 'build-manifest.json') -Raw | ConvertFrom-Json
        Check "$rid manifest version equals Directory.Build.props" ($manifest.version -eq $version)
        Check "$rid manifest rid" ($manifest.rid -eq $rid)
        Check "$rid manifest has a signed flag" ($null -ne $manifest.PSObject.Properties['signed'])
        $releaseDate = if ($null -eq $manifest.PSObject.Properties['releaseDate']) { '' } elseif ($manifest.releaseDate -is [DateTime]) { $manifest.releaseDate.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { "$($manifest.releaseDate)" }
        Check "$rid manifest has a release date (yyyy-MM-dd)" $(try { Assert-KgReleaseDateText $releaseDate; $true } catch { $false }) $releaseDate
        Check "$rid manifest file count" ($manifest.fileCount -eq @(Get-ChildItem -LiteralPath (Join-Path $temp $root) -Recurse -File | Where-Object { $_.Name -ne 'build-manifest.json' }).Count)
        $readme = [System.IO.File]::ReadAllText((Join-Path $temp $root 'README.txt'))
        Check "$rid README.txt names the online guide of this version" ($readme.Contains((Get-KgGuideUrl -Version $version)) -and -not $readme.Contains('@GUIDE_URL@'))
        foreach ($license in 'LICENSE.md', 'LICENSE-Commercial-Internal-Server.md', 'LICENSE-Commercial-Public-Server.md') {
            Check "$rid $license is the repository's text, and README.txt names it" (
                (Get-FileHash -LiteralPath (Join-Path $temp $root $license)).Hash -eq (Get-FileHash -LiteralPath (Join-Path $repo $license)).Hash -and
                $readme.Contains($license))
        }
        $guide = @(Get-ChildItem -LiteralPath (Join-Path $temp $root 'docs') -File -Filter '*.md')
        Check "$rid docs/ holds every page of the user guide" ($guide.Count -eq @(Get-ChildItem -LiteralPath (Join-Path $repo 'docs' 'guide') -File -Filter '*.md').Count)
        Check "$rid the guide has no links that leave it" (@($guide | Where-Object { [System.IO.File]::ReadAllText($_.FullName).Contains('](../') }).Count -eq 0)
        if ($windows) {
            $bytes = [System.IO.File]::ReadAllBytes((Join-Path $temp $root 'run.cmd'))
            $crlf = ([System.Text.Encoding]::ASCII.GetString($bytes) -split "`r`n").Count
            Check "$rid run.cmd uses CRLF" ($crlf -gt 1 -and -not ([System.Text.Encoding]::ASCII.GetString($bytes) -match "(?<!\r)\n"))
        }
        else {
            $text = [System.IO.File]::ReadAllText((Join-Path $temp $root 'run.sh'))
            Check "$rid run.sh uses LF" (-not $text.Contains("`r"))
        }
    }
    finally { Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue }
}

# ---------------------------------------------------------------- 2. run test (host rid)
function New-TestCertificates([string] $Directory) {
    New-Item -ItemType Directory -Path $Directory -Force | Out-Null
    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=KeysGateway test', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
    $san.AddDnsName('localhost'); $san.AddIpAddress([System.Net.IPAddress]::Loopback)
    $request.CertificateExtensions.Add($san.Build())
    $cert = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(30))
    [System.IO.File]::WriteAllText((Join-Path $Directory 'server.pem'), $cert.ExportCertificatePem())
    [System.IO.File]::WriteAllText((Join-Path $Directory 'server-key.pem'), $rsa.ExportPkcs8PrivateKeyPem())
    # A client CA (any certificate; no KMIP client connects in this test).
    $caKey = [System.Security.Cryptography.RSA]::Create(2048)
    $ca = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=KeysGateway test client CA', $caKey, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $ca.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
    $caCert = $ca.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(30))
    [System.IO.File]::WriteAllText((Join-Path $Directory 'client-ca.pem'), $caCert.ExportCertificatePem())
}

function Get-FreePort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start(); $port = $listener.LocalEndpoint.Port; $listener.Stop()
    return $port
}

function Invoke-Server([string] $Dir, [string[]] $Arguments) {
    # Runs KeysGateway.Server directly (administration commands); returns the output lines and sets $script:LastExit.
    $exe = Join-Path $Dir $(if ($IsWindows) { 'KeysGateway.Server.exe' } else { 'KeysGateway.Server' })
    $output = & $exe @Arguments 2>&1 | ForEach-Object { "$_" }
    $script:LastExit = $LASTEXITCODE
    return $output
}

function Start-Server([string] $Dir, [string] $LogPrefix) {
    # Starts run.cmd / run.sh from a different working directory.
    $launcher = Join-Path $Dir $(if ($IsWindows) { 'run.cmd' } else { 'run.sh' })
    $stdout = "$LogPrefix.out"; $stderr = "$LogPrefix.err"
    $options = @{ FilePath = $launcher; WorkingDirectory = [System.IO.Path]::GetTempPath(); PassThru = $true
        RedirectStandardOutput = $stdout; RedirectStandardError = $stderr }
    # -WindowStyle exists only on Windows; PowerShell on Linux refuses the parameter.
    if ($IsWindows) { $options.WindowStyle = 'Hidden' }
    $process = Start-Process @options
    return [pscustomobject]@{ Process = $process; Stdout = $stdout; Stderr = $stderr }
}

function Wait-Health([int] $Port, [object] $Server, [int] $Seconds = 40) {
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($Server.Process.HasExited) { return $false }
        try {
            $response = Invoke-WebRequest -Uri "http://127.0.0.1:$Port/health/live" -TimeoutSec 3 -SkipHttpErrorCheck
            if ($response.StatusCode -eq 200) { return $true }
        }
        catch { }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Stop-Server([object] $Server) {
    # Reports how the server was stopped: 'interrupt' (SIGINT on Linux) or 'kill' (Windows has no Ctrl+C for a hidden
    # console process; the process tree is killed instead).
    if ($Server.Process.HasExited) { return 'already exited' }
    if (-not $IsWindows) {
        # run.sh execs the server, so the process is the server.
        & kill -INT $Server.Process.Id
        if ($Server.Process.WaitForExit(15000)) { return "interrupt (exit code $($Server.Process.ExitCode))" }
    }
    if ($IsWindows) { & taskkill /PID $Server.Process.Id /T /F | Out-Null } else { $Server.Process.Kill($true) }
    [void] $Server.Process.WaitForExit(10000)
    return 'kill (fallback)'
}

function Show-ServerLog([object] $Server) {
    foreach ($f in $Server.Stdout, $Server.Stderr) {
        if (Test-Path -LiteralPath $f) { Write-Host "--- $f"; Get-Content -LiteralPath $f -Tail 25 | ForEach-Object { Write-Host "    $_" } }
    }
}

function Join-Json([string] $File, [scriptblock] $Edit) {
    $options = [System.Text.Json.JsonDocumentOptions]@{ CommentHandling = 'Skip'; AllowTrailingCommas = $true }
    $node = [System.Text.Json.Nodes.JsonNode]::Parse([System.IO.File]::ReadAllText($File), $null, $options)
    & $Edit $node
    $write = [System.Text.Json.JsonSerializerOptions]@{ WriteIndented = $true }
    [System.IO.File]::WriteAllText($File, $node.ToJsonString($write))
}

if (-not $SkipRun) {
    $hostRid = Get-HostRid
    if ($rids -notcontains $hostRid) {
        $skipped.Add("run test: no package for host $hostRid")
    }
    else {
        Write-Host "Run test ($hostRid)"
        $windows = Test-KgWindowsRid $hostRid
        $ext = if ($windows) { '.zip' } else { '.tar.gz' }
        $work = Join-Path ([System.IO.Path]::GetTempPath()) ('kg-xcopy-' + [Guid]::NewGuid().ToString('N'))
        $server = $null
        $savedKey = $env:KEYSGATEWAY_DEVELOPMENT_KEY
        try {
            New-Item -ItemType Directory -Path $work | Out-Null
            $dir = Join-Path $work "keysgateway-$version-$hostRid"
            Expand-Package (Join-Path $packages "keysgateway-$version-$hostRid$ext") $work
            $configDir = Join-Path $dir 'config'
            Check 'extracted: no appsettings.json yet' (-not (Test-Path -LiteralPath (Join-Path $configDir 'appsettings.json')))
            Check 'extracted: the example configuration is in config/' (Test-Path -LiteralPath (Join-Path $configDir 'appsettings.example.json'))

            # Key for the Development protector: base64, exactly 32 bytes; only in this process (and so its children).
            $env:KEYSGATEWAY_DEVELOPMENT_KEY = [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32))

            $certs = Join-Path $configDir 'certs'
            New-TestCertificates $certs
            $secrets = Join-Path $configDir 'secrets'
            New-Item -ItemType Directory -Path $secrets -Force | Out-Null
            $data = Join-Path $dir 'data'   # shipped empty in the package; the server does not create it
            Check 'the package has a data directory' (Test-Path -LiteralPath $data -PathType Container)
            $ports = @{ kmip = Get-FreePort; vault = Get-FreePort; health = Get-FreePort }
            $pepper = Join-Path $secrets 'token-pepper'

            $out = Invoke-Server $dir @('pepper', 'create', '--out', $pepper)
            Check 'pepper create' ($script:LastExit -eq 0 -and (Test-Path -LiteralPath $pepper)) ($out -join ' | ')

            # Relative paths: resolved against the content root (the config folder), not the working directory.
            $out = Invoke-Server $dir @('config', 'init', '--out', (Join-Path $configDir 'appsettings.json'), '--backend', 'development',
                '--data-dir', '../data', '--acknowledge-single-copy', '--server-cert', 'certs/server.pem', '--server-key', 'certs/server-key.pem',
                '--client-ca', 'certs/client-ca.pem', '--pepper-file', 'secrets/token-pepper',
                '--kmip-port', "$($ports.kmip)", '--vault-port', "$($ports.vault)", '--health-port', "$($ports.health)")
            Check 'config init' ($script:LastExit -eq 0) ($out -join ' | ')
            $again = Invoke-Server $dir @('config', 'init', '--out', (Join-Path $configDir 'appsettings.json'), '--backend', 'development',
                '--data-dir', $data, '--acknowledge-single-copy')
            Check 'config init does not overwrite without --force' ($script:LastExit -ne 0)

            $out = Invoke-Server $dir @('config', 'validate', '--contentRoot', $configDir)
            Check 'config validate' ($script:LastExit -eq 0) ($out -join ' | ')

            # Certificates for a trial: cert create, then a configuration that uses them passes the start-up checks, which
            # load the server certificate with its key and the client CA.
            $generated = Join-Path $work 'generated'
            $generatedCerts = Join-Path $generated 'certs'
            New-Item -ItemType Directory -Path (Join-Path $generated 'data') -Force | Out-Null
            $out = Invoke-Server $dir @('cert', 'create', '--out-dir', $generatedCerts, '--host', 'gateway.test')
            Check 'cert create' ($script:LastExit -eq 0 -and @('ca.pem', 'server.pem', 'server.key', 'client.pem', 'client.key' |
                    Where-Object { Test-Path -LiteralPath (Join-Path $generatedCerts $_) }).Count -eq 5) ($out -join ' | ')
            Check 'cert create keeps no authority key' (-not (Test-Path -LiteralPath (Join-Path $generatedCerts 'ca.key')))
            Check 'cert create prints no private key' (@($out | Where-Object { $_ -cmatch 'PRIVATE KEY' }).Count -eq 0)
            $null = Invoke-Server $dir @('cert', 'create', '--out-dir', $generatedCerts)
            Check 'cert create does not overwrite' ($script:LastExit -eq 2)
            $generatedPepper = Join-Path $generated 'token-pepper'
            $null = Invoke-Server $dir @('pepper', 'create', '--out', $generatedPepper)
            $out = Invoke-Server $dir @('config', 'init', '--out', (Join-Path $generated 'appsettings.json'), '--backend', 'development',
                '--data-dir', (Join-Path $generated 'data'), '--acknowledge-single-copy',
                '--server-cert', (Join-Path $generatedCerts 'server.pem'), '--server-key', (Join-Path $generatedCerts 'server.key'),
                '--client-ca', (Join-Path $generatedCerts 'ca.pem'), '--pepper-file', $generatedPepper,
                '--kmip-port', "$($ports.kmip)", '--vault-port', "$($ports.vault)", '--health-port', "$($ports.health)")
            Check 'config init with the generated certificates' ($script:LastExit -eq 0) ($out -join ' | ')
            $out = Invoke-Server $dir @('config', 'validate', '--contentRoot', $generated)
            Check 'config validate accepts the generated certificates' ($script:LastExit -eq 0) ($out -join ' | ')
            $out = Invoke-Server $dir @('token', 'create', '--pepper-file', $pepper, '--contentRoot', $configDir)
            $tokenLine = $out | Where-Object { $_ -match '^Token\b' } | Select-Object -First 1
            $token = if ($tokenLine) { ($tokenLine -split '\s+')[-1] } else { '' }
            $hash = ($out | Where-Object { $_ -match '\b[0-9a-f]{64}\b' } | Select-Object -First 1)
            $hash = if ($hash -match '\b([0-9a-f]{64})\b') { $Matches[1] } else { '' }
            # The details of a failure must not show the token: long words are masked.
            Check 'token create prints a token and a hash' ($script:LastExit -eq 0 -and $token -and $hash) (($out -join ' | ') -replace '\S{20,}', '***')

            Join-Json (Join-Path $configDir 'appsettings.json') {
                param($root)
                $tokens = $root['KeysGateway']['Vault']['Tokens']
                $entry = [System.Text.Json.Nodes.JsonObject]::new()
                $entry['Name'] = 'xcopy-test'; $entry['Namespace'] = 'default'; $entry['TokenHash'] = $hash
                $entry['Mounts'] = [System.Text.Json.Nodes.JsonArray]::new([System.Text.Json.Nodes.JsonValue]::Create('tde'))
                $tokens.Add($entry)
            }
            $out = Invoke-Server $dir @('config', 'validate', '--contentRoot', $configDir)
            Check 'config validate with the token' ($script:LastExit -eq 0) ($out -join ' | ')

            $server = Start-Server $dir (Join-Path $work 'server1')
            $healthy = Wait-Health $ports.health $server
            Check "$(if ($windows) { 'run.cmd' } else { 'run.sh' }) starts the server from another directory; /health/live is 200" $healthy
            if (-not $healthy) { Show-ServerLog $server }
            if ($healthy) {
                $headers = @{ 'X-Vault-Token' = $token }
                $uri = "https://127.0.0.1:$($ports.vault)/v1/tde/data/xcopy-test"
                $body = '{"data":{"value":"survives"}}'
                $put = Invoke-WebRequest -Uri $uri -Method Put -Headers $headers -ContentType 'application/json' -Body $body -SkipCertificateCheck -SkipHttpErrorCheck
                Check 'Vault API: write a secret' ($put.StatusCode -in 200, 204) "status $($put.StatusCode)"
                $get = Invoke-WebRequest -Uri $uri -Headers $headers -SkipCertificateCheck -SkipHttpErrorCheck
                Check 'Vault API: read it back' ($get.StatusCode -eq 200 -and $get.Content -match 'survives') "status $($get.StatusCode)"
                $denied = Invoke-WebRequest -Uri $uri -Headers @{ 'X-Vault-Token' = 'wrong' } -SkipCertificateCheck -SkipHttpErrorCheck
                Check 'Vault API: a wrong token is refused' ($denied.StatusCode -in 401, 403) "status $($denied.StatusCode)"
            }
            $how = Stop-Server $server
            Write-Host "  note stopped by: $how"
            Check 'server stopped' $server.Process.HasExited
            $configBefore = (Get-FileHash -LiteralPath (Join-Path $configDir 'appsettings.json')).Hash
            $dataFiles = @(Get-ChildItem -LiteralPath $data -Recurse -File -ErrorAction SilentlyContinue)
            Check 'the data directory was written' ($dataFiles.Count -gt 0)

            # ---------------------------------------------------------- upgrade over the first extraction
            if ($SkipUpgrade) {
                $skipped.Add('upgrade test (-SkipUpgrade)')
            }
            else {
                Write-Host "Upgrade test ($hostRid)"
                $newVersion = ($version -split '-')[0] -replace '\d+$', { [string] ([int] $_.Value + 1) }
                $newArtifacts = Join-Path $work 'newer-build'
                & pwsh -NoProfile -File (Join-Path $repo 'setup' 'build.ps1') -Targets $hostRid -Packages xcopy -VersionOverride $newVersion -SkipSigning -ArtifactsDir $newArtifacts | ForEach-Object { Write-Host "    $_" }
                Check 'a newer build was made' ($LASTEXITCODE -eq 0)
                $newer = Join-Path $newArtifacts 'packages' "keysgateway-$newVersion-$hostRid$ext"
                Check 'the newer package exists' (Test-Path -LiteralPath $newer)
                if (Test-Path -LiteralPath $newer) {
                    $newRoot = Join-Path $work 'unpack-newer'
                    Expand-Package $newer $newRoot
                    # Unpack over the installed folder, as a user would copy the new folder's contents over the old one.
                    Copy-Item -Path (Join-Path $newRoot "keysgateway-$newVersion-$hostRid" '*') -Destination $dir -Recurse -Force
                    $manifest = Get-Content -LiteralPath (Join-Path $dir 'build-manifest.json') -Raw | ConvertFrom-Json
                    Check 'the folder now has the newer version' ($manifest.version -eq $newVersion)
                    Check 'config/appsettings.json survived unchanged' ((Get-FileHash -LiteralPath (Join-Path $configDir 'appsettings.json')).Hash -eq $configBefore)
                    Check 'the pepper file survived' (Test-Path -LiteralPath $pepper)
                    Check 'the data files survived' (@(Get-ChildItem -LiteralPath $data -Recurse -File).Count -ge $dataFiles.Count)
                    $server = Start-Server $dir (Join-Path $work 'server2')
                    $healthy = Wait-Health $ports.health $server
                    Check 'the upgraded server starts; /health/live is 200' $healthy
                    if (-not $healthy) { Show-ServerLog $server }
                    if ($healthy) {
                        $get = Invoke-WebRequest -Uri "https://127.0.0.1:$($ports.vault)/v1/tde/data/xcopy-test" -Headers @{ 'X-Vault-Token' = $token } -SkipCertificateCheck -SkipHttpErrorCheck
                        Check 'the upgraded server still serves the secret written before the upgrade' ($get.StatusCode -eq 200 -and $get.Content -match 'survives') "status $($get.StatusCode)"
                    }
                    Write-Host "  note stopped by: $(Stop-Server $server)"
                }
            }
        }
        finally {
            if ($server -and -not $server.Process.HasExited) { [void] (Stop-Server $server) }
            $env:KEYSGATEWAY_DEVELOPMENT_KEY = $savedKey
            if ($null -eq $savedKey) { Remove-Item Env:KEYSGATEWAY_DEVELOPMENT_KEY -ErrorAction SilentlyContinue }
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# ---------------------------------------------------------------- 3. Linux package in a container
function Resolve-Docker {
    $command = Get-Command docker -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    if ($IsWindows -and $env:LOCALAPPDATA) {
        $candidate = Join-Path $env:LOCALAPPDATA 'Programs' 'docker-cli' 'docker.exe'
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    return $null
}

if ($DockerContext -and -not $SkipRun) {
    Write-Host "Linux container run test (Docker context '$DockerContext')"
    if ($DockerContext -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]*$') { throw "'$DockerContext' is not a valid Docker context name." }
    $docker = Resolve-Docker
    if (-not $docker) { throw 'docker was not found.' }
    $env:MSYS_NO_PATHCONV = '1'
    $arch = & $docker --context $DockerContext info --format '{{.Architecture}}' 2>$null
    $rid = if ("$arch" -match 'aarch64|arm64') { 'linux-arm64' } else { 'linux-x64' }
    $archive = Join-Path $packages "keysgateway-$version-$rid.tar.gz"
    Check "the $rid package exists for the engine ($arch)" (Test-Path -LiteralPath $archive)
    if (Test-Path -LiteralPath $archive) {
        $container = 'kg-xcopy-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
        # The script runs inside the container: the package is copied in (docker cp), nothing is mounted from this machine.
        $inner = @'
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq curl openssl ca-certificates libicu74 >/dev/null 2>&1 || apt-get install -y -qq curl openssl ca-certificates >/dev/null
mkdir -p /opt && tar -xzf /tmp/package.tar.gz -C /opt
dir=$(ls -d /opt/keysgateway-*)
[ -x "$dir/run.sh" ] || { echo "run.sh is not executable"; exit 10; }
[ -x "$dir/KeysGateway.Server" ] || { echo "KeysGateway.Server is not executable"; exit 11; }
[ -d "$dir/data" ] || { echo "the package has no data folder"; exit 12; }
mkdir -p "$dir/config/certs" "$dir/config/secrets"
openssl req -x509 -newkey rsa:2048 -nodes -days 5 -subj "/CN=localhost" -keyout "$dir/config/certs/server-key.pem" -out "$dir/config/certs/server.pem" 2>/dev/null
cp "$dir/config/certs/server.pem" "$dir/config/certs/client-ca.pem"
"$dir/KeysGateway.Server" pepper create --out "$dir/config/secrets/token-pepper"
export KEYSGATEWAY_DEVELOPMENT_KEY=$(head -c 32 /dev/urandom | base64)
"$dir/KeysGateway.Server" config init --out "$dir/config/appsettings.json" --backend development --data-dir ../data --acknowledge-single-copy \
    --server-cert certs/server.pem --server-key certs/server-key.pem --client-ca certs/client-ca.pem --pepper-file secrets/token-pepper
"$dir/KeysGateway.Server" config validate --contentRoot "$dir/config"
cd /
"$dir/run.sh" >/tmp/server.log 2>&1 &
pid=$!
ok=0
for i in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:8201/health/live >/dev/null 2>&1; then ok=1; break; fi
  kill -0 "$pid" 2>/dev/null || break
  sleep 1
done
if [ "$ok" != 1 ]; then echo "health probe failed"; tail -n 30 /tmp/server.log; exit 20; fi
echo "HEALTH-OK $(curl -fsS http://127.0.0.1:8201/health/live)"
kill -TERM "$pid"
for i in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
if kill -0 "$pid" 2>/dev/null; then kill -KILL "$pid"; echo "server ignored SIGTERM"; exit 30; fi
code=0; wait "$pid" || code=$?
echo "STOPPED exit code $code"
'@
        try {
            & $docker --context $DockerContext create --name $container $DockerImage sleep 600 | Out-Null
            Check 'container created' ($LASTEXITCODE -eq 0)
            & $docker --context $DockerContext start $container | Out-Null
            & $docker --context $DockerContext cp $archive "${container}:/tmp/package.tar.gz"
            Check 'package copied into the container' ($LASTEXITCODE -eq 0)
            $script = Join-Path ([System.IO.Path]::GetTempPath()) ("kg-inner-" + [Guid]::NewGuid().ToString('N') + '.sh')
            [System.IO.File]::WriteAllText($script, ($inner -replace "`r`n", "`n"), [System.Text.UTF8Encoding]::new($false))
            try { & $docker --context $DockerContext cp $script "${container}:/tmp/inner.sh" } finally { Remove-Item -LiteralPath $script -Force }
            $output = & $docker --context $DockerContext exec $container sh /tmp/inner.sh 2>&1 | ForEach-Object { "$_" }
            $exit = $LASTEXITCODE
            $output | Select-Object -Last 15 | ForEach-Object { Write-Host "    $_" }
            Check 'extract, config init, run.sh, /health/live inside the container' ($exit -eq 0 -and @($output -match 'HEALTH-OK').Count -gt 0)
            Check 'the server stopped on SIGTERM' (@($output -match 'STOPPED exit code 0').Count -gt 0)
        }
        finally { & $docker --context $DockerContext rm -f $container 2>&1 | Out-Null }
    }
}
elseif (-not $DockerContext) {
    $skipped.Add('Linux container run test (no -DockerContext)')
}

# ---------------------------------------------------------------- 4. Server image
if ($DockerContext -and -not $SkipImage) {
    Write-Host "Server image build test (Docker context '$DockerContext')"
    if ($DockerContext -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]*$') { throw "'$DockerContext' is not a valid Docker context name." }
    $docker = Resolve-Docker
    if (-not $docker) { throw 'docker was not found.' }
    $env:MSYS_NO_PATHCONV = '1'
    # The same date as `TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%d` in the Dockerfile's build command.
    $imageDate = Get-KgReleaseDate
    $image = 'keysgateway-xcopy-test:' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
    $dockerfile = Join-Path $repo 'src' 'KeysGateway.Server' 'Dockerfile'
    try {
        $output = @(& $docker --context $DockerContext build -q -f $dockerfile --build-arg "RELEASE_DATE=$imageDate" -t $image $repo 2>&1 | ForEach-Object { "$_" })
        $built = $LASTEXITCODE -eq 0
        if (-not $built) { $output | Select-Object -Last 15 | ForEach-Object { Write-Host "    $_" } }
        Check "the image builds with RELEASE_DATE=$imageDate" $built
        if ($built) {
            $output = @(& $docker --context $DockerContext run --rm $image admin help 2>&1 | ForEach-Object { "$_" })
            Check 'the image runs admin help' ($LASTEXITCODE -eq 0) ($output | Select-Object -Last 5 | Out-String)
        }
        # Without the date the build stops at the check (the restore layer is cached from the build above).
        $output = @(& $docker --context $DockerContext build -f $dockerfile -t "$image-nodate" $repo 2>&1 | ForEach-Object { "$_" })
        Check 'a build without RELEASE_DATE fails, saying that RELEASE_DATE is missing' ($LASTEXITCODE -ne 0 -and ($output -join "`n") -match 'RELEASE_DATE must be') ($output | Select-Object -Last 5 | Out-String)
    }
    finally {
        & $docker --context $DockerContext image rm -f $image "$image-nodate" 2>&1 | Out-Null
    }
}
elseif (-not $DockerContext) {
    $skipped.Add('Server image build test (no -DockerContext)')
}

Write-Host ''
foreach ($s in $skipped) { Write-Host "SKIPPED: $s" }
if ($failures.Count -gt 0) {
    Write-Host "FAILED: $($failures.Count) check(s)"
    $failures | ForEach-Object { Write-Host "  - $_" }
    exit 1
}
Write-Host 'PASSED'
exit 0
