#Requires -Version 7.3
<#
.SYNOPSIS
    Signs Windows binaries with a private signing command and verifies the result.
.DESCRIPTION
    The signing command is not part of this repository (it needs a hardware token and holds the credentials). It is
    named by the environment variable KEYSGATEWAY_SIGN_PE_CMD (default C:\Tools\sign_pe.cmd; a variable that names a
    missing file is an error, a missing default means no signing command) and is called once per
    file with the file path as its only argument. Its output is discarded, because it may contain secrets; only the
    exit code counts. Each file gets up to 5 attempts. A file counts as signed only when Get-AuthenticodeSignature
    reports Valid, the signer's subject has O=Allied Bits Ltd., and the signature carries a timestamp.
    A signing command that accounts other than SYSTEM, Administrators, TrustedInstaller and the current user can change
    (as owner or through an access entry, on the file or on a folder above it) is refused, and so is a PATH with a
    folder such an account can write to (the command calls signtool by name). The command runs in its own folder with
    NoDefaultCurrentDirectoryInExePath=1, so that cmd.exe does not look for signtool in the current folder first.
    This script never handles passwords.
    When no signing command is configured, signing is skipped with a message, unless -Require is given (then it fails).
    The script writes $true to the output stream when the files were signed and $false when signing was skipped.
    An empty file list is an error.
.PARAMETER Files
    The files to sign.
.PARAMETER Require
    Fail when signing is not possible (no command, not Windows) instead of skipping.
.PARAMETER SelfTest
    Test the retry and verification logic with a stand-in command; signs nothing.
#>
[CmdletBinding()]
param(
    [string[]] $Files = @(),
    [switch] $Require,
    [switch] $SelfTest
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module (Join-Path $PSScriptRoot 'Common' 'KgBuild.psm1') -Force

$script:ExpectedOrganization = 'O=Allied Bits Ltd.'
$script:MaxAttempts = 5
$script:RetryDelaySeconds = 5

# Pure check of a signature description; returns $null when acceptable, otherwise the reason.
function Get-SignatureProblem {
    param([string] $Status, [string] $Subject, [bool] $HasTimestamp)
    if ($Status -ne 'Valid') { return "signature status is '$Status'" }
    # Match the whole RDN so that "O=Allied Bits Ltd.X" or an OU with the same text does not pass.
    $parts = @(($Subject -split ',\s*(?=[A-Za-z]+=)') | ForEach-Object { $_.Trim() })
    if ($parts -notcontains $script:ExpectedOrganization) { return "signer is not '$($script:ExpectedOrganization)'" }
    if (-not $HasTimestamp) { return 'the signature has no timestamp' }
    return $null
}

function Test-FileSignature {
    param([string] $Path)
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    $subject = if ($signature.SignerCertificate) { $signature.SignerCertificate.Subject } else { '' }
    return Get-SignatureProblem -Status "$($signature.Status)" -Subject $subject -HasTimestamp ($null -ne $signature.TimeStamperCertificate)
}

# Signs one file; $Command is the executable, $Verify a scriptblock returning $null or a problem text.
function Invoke-SignFile {
    param([string] $Command, [string] $Path, [scriptblock] $Verify)
    $last = ''
    $output = @()
    for ($attempt = 1; $attempt -le $script:MaxAttempts; $attempt++) {
        $global:LASTEXITCODE = 0
        # The output is discarded unread: it may contain a PIN or password, and the build transcript is kept. Only
        # the number of lines is reported, so that a silent command can be told from a talkative one.
        $output = @(Invoke-KgSigningCommand -Command $Command -Arguments @($Path))
        $code = $LASTEXITCODE
        if ($code -ne 0) {
            $last = "the signing command exited with code $code"
        }
        else {
            $problem = & $Verify $Path
            if (-not $problem) {
                Write-Host "Signed: $Path (attempt $attempt)"
                return
            }
            $last = $problem
        }
        Write-Host "Signing attempt $attempt of $($script:MaxAttempts) failed for ${Path}: $last"
        if ($attempt -lt $script:MaxAttempts -and $script:RetryDelaySeconds -gt 0) {
            Start-Sleep -Seconds $script:RetryDelaySeconds
        }
    }
    $lines = $output.Count
    $output = $null
    throw "Could not sign $Path after $($script:MaxAttempts) attempts: $last (the signing command wrote $lines lines, not shown because they may contain secrets; run it by hand to see them)"
}

function Get-SigningCommand {
    # The signing command (a full path), or $null when none is configured; see Get-KgPeSigningCommand.
    return Get-KgPeSigningCommand
}

function Invoke-SelfTest {
    $script:RetryDelaySeconds = 0
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ('kg-sign-selftest-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    $failures = [System.Collections.Generic.List[string]]::new()
    $script:LastError = ''
    function Check($name, $condition) {
        if ($condition) { Write-Host "  ok   $name" } else { Write-Host "  FAIL $name"; $failures.Add($name) }
    }
    try {
        # Signature policy.
        $good = 'CN=Allied Bits Ltd., O=Allied Bits Ltd., L=Somewhere, C=XX'
        Check 'valid signature passes' ($null -eq (Get-SignatureProblem 'Valid' $good $true))
        Check 'bad status fails' ($null -ne (Get-SignatureProblem 'HashMismatch' $good $true))
        Check 'other signer fails' ($null -ne (Get-SignatureProblem 'Valid' 'CN=Someone, O=Other Ltd.' $true))
        Check 'longer organization fails' ($null -ne (Get-SignatureProblem 'Valid' 'CN=X, O=Allied Bits Ltd.X' $true))
        Check 'OU with the same text fails' ($null -ne (Get-SignatureProblem 'Valid' 'CN=X, OU=Allied Bits Ltd.' $true))
        Check 'missing timestamp fails' ($null -ne (Get-SignatureProblem 'Valid' $good $false))

        # A stand-in "signing command" that fails N times, then drops a marker file; the stand-in verifier looks for it.
        $counterFile = Join-Path $work 'count'
        $isWin = $IsWindows
        $standIn = if ($isWin) { Join-Path $work 'stand-in.cmd' } else { Join-Path $work 'stand-in.sh' }
        if ($isWin) {
            Set-Content -LiteralPath $standIn -Encoding ascii -Value @(
                '@echo off',
                'setlocal EnableDelayedExpansion',
                'set /a n=0',
                "if exist `"$counterFile`" set /p n=<`"$counterFile`"",
                'set /a n=n+1',
                "echo !n!>`"$counterFile`"",
                'if !n! LEQ %KG_SELFTEST_FAILURES% exit /b 3',
                'echo signed>"%~1.signed"',
                'exit /b 0')
        }
        else {
            Set-Content -LiteralPath $standIn -Value @(
                '#!/bin/sh',
                "n=0; [ -f '$counterFile' ] && n=`$(cat '$counterFile')",
                'n=$((n+1))',
                "echo `$n > '$counterFile'",
                '[ "$n" -le "$KG_SELFTEST_FAILURES" ] && exit 3',
                'echo signed > "$1.signed"',
                'exit 0')
            & chmod +x $standIn
        }
        $verify = { param($p) if (Test-Path -LiteralPath "$p.signed") { $null } else { 'no signature marker' } }
        $target = Join-Path $work 'file.bin'
        Set-Content -LiteralPath $target -Value 'x'

        function Reset-StandIn($failures) {
            Remove-Item -LiteralPath $counterFile, "$target.signed" -Force -ErrorAction SilentlyContinue
            $env:KG_SELFTEST_FAILURES = "$failures"
        }
        function Attempts { if (Test-Path -LiteralPath $counterFile) { [int] (Get-Content -LiteralPath $counterFile -Raw).Trim() } else { 0 } }
        $quiet = { param($c, $p, $v) try { Invoke-SignFile -Command $c -Path $p -Verify $v *> $null; $true } catch { $script:LastError = $_.Exception.Message; $false } }

        Reset-StandIn 0
        Check 'success on the first attempt' ((& $quiet $standIn $target $verify) -and (Attempts) -eq 1)
        Reset-StandIn 2
        Check 'success after two failures' ((& $quiet $standIn $target $verify) -and (Attempts) -eq 3)
        Reset-StandIn 4
        Check 'success on the fifth attempt' ((& $quiet $standIn $target $verify) -and (Attempts) -eq 5)
        Reset-StandIn 5
        $ok = & $quiet $standIn $target $verify
        Check 'gives up after five attempts' ((-not $ok) -and (Attempts) -eq 5 -and $script:LastError -match '5 attempts')
        Reset-StandIn 0
        $rejecting = { param($p) 'rejected' }
        $ok = & $quiet $standIn $target $rejecting
        Check 'a command that succeeds but is not verified fails' ((-not $ok) -and (Attempts) -eq 5)

        # Configuration handling.
        $saved = $env:KEYSGATEWAY_SIGN_PE_CMD
        $env:KEYSGATEWAY_SIGN_PE_CMD = Join-Path $work 'missing-command'
        $message = try { [void] (Get-SigningCommand); '' } catch { $_.Exception.Message }
        Check 'a set KEYSGATEWAY_SIGN_PE_CMD that names a missing file is an error' ($message -match 'missing-command.*does not exist')
        $env:KEYSGATEWAY_SIGN_PE_CMD = ''
        $expected = if ($IsWindows -and (Test-Path -LiteralPath 'C:\Tools\sign_pe.cmd' -PathType Leaf)) { 'C:\Tools\sign_pe.cmd' } else { $null }
        Check 'an unset KEYSGATEWAY_SIGN_PE_CMD uses the default only when it exists' ((Get-SigningCommand) -eq $expected)
        $env:KEYSGATEWAY_SIGN_PE_CMD = $standIn
        Check 'configured command is found' ((Get-SigningCommand) -eq $standIn)
        $env:KEYSGATEWAY_SIGN_PE_CMD = $saved

        # A signing command that other local accounts can change is refused.
        if ($IsWindows) {
            $open = Join-Path $work 'open'
            New-Item -ItemType Directory -Path $open | Out-Null
            $openCommand = Join-Path $open 'sign.cmd'
            Set-Content -LiteralPath $openCommand -Encoding ascii -Value '@exit /b 0'
            & icacls $open /grant '*S-1-1-0:(OI)(CI)M' /Q | Out-Null
            $message = try { Assert-KgTrustedTool -Path $openCommand -What 'The signing command'; '' } catch { $_.Exception.Message }
            Check 'a signing command that Everyone can change is refused' ($message -match 'Everyone' -and $message -match 'other local accounts')

            # signtool is found on PATH: a PATH folder that Everyone can write to is refused, with the folder named.
            $system = [Environment]::SystemDirectory
            $message = try { Assert-KgSafePath -PathValue "$system;$open"; '' } catch { $_.Exception.Message }
            Check 'a PATH folder that Everyone can write to is refused' ($message -match [regex]::Escape($open) -and $message -match 'Everyone' -and
                $message -match "PATH = '$([regex]::Escape($system))'")
            Check 'a relative PATH folder is refused' (@(Get-KgUnsafePathFolders -PathValue "$system;%SystemRoot%\system32").Count -eq 1)
            Check 'the system folder alone on PATH passes' (@(Get-KgUnsafePathFolders -PathValue $system).Count -eq 0)

            # The command runs in its own folder, with NoDefaultCurrentDirectoryInExePath=1 (cmd.exe then does not run
            # programs from the current folder).
            $probeDir = Join-Path $work 'probe'
            New-Item -ItemType Directory -Path $probeDir | Out-Null
            $probe = Join-Path $probeDir 'probe.cmd'
            $probeOut = Join-Path $work 'probe.txt'
            Set-Content -LiteralPath $probe -Encoding ascii -Value @('@echo off', ">`"$probeOut`" echo %CD%^|%NoDefaultCurrentDirectoryInExePath%", 'exit /b 0')
            $before = $env:NoDefaultCurrentDirectoryInExePath
            [void] (Invoke-KgSigningCommand -Command $probe -Arguments @($target))
            $seen = if (Test-Path -LiteralPath $probeOut) { (Get-Content -LiteralPath $probeOut -Raw).Trim() } else { '' }
            Check 'the signing command runs in its own folder with NoDefaultCurrentDirectoryInExePath=1' ($seen -eq "$probeDir|1")
            Check 'the environment of the build itself is unchanged' ($env:NoDefaultCurrentDirectoryInExePath -eq $before)
        }
    }
    finally {
        Remove-Item Env:KG_SELFTEST_FAILURES -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($failures.Count -gt 0) {
        throw "Signing self-test failed: $($failures -join '; ')"
    }
    Write-Host 'Signing self-test passed.'
}

try {
    if ($SelfTest) {
        Invoke-SelfTest
        return
    }
    if ($Files.Count -eq 0) { throw 'No files to sign were given.' }
    foreach ($file in $Files) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "File to sign not found: $file" }
    }
    if (-not $IsWindows) {
        if ($Require) { throw 'Signing is only possible on Windows.' }
        Write-Host 'Signing skipped: not running on Windows.'
        Write-Output $false
        return
    }
    $command = Get-SigningCommand
    if (-not $command) {
        if ($Require) { throw 'Signing is required, but no signing command is configured (set KEYSGATEWAY_SIGN_PE_CMD).' }
        Write-Host 'Signing skipped: no signing command configured (set KEYSGATEWAY_SIGN_PE_CMD).'
        Write-Output $false
        return
    }
    # The command runs while the signing token is present: refuse one that other local accounts can replace, and a
    # PATH from which they could have it run their own signtool.
    Assert-KgTrustedTool -Path $command -What 'The signing command'
    Assert-KgSafePath
    foreach ($file in $Files) {
        Invoke-SignFile -Command $command -Path (Resolve-Path -LiteralPath $file).Path -Verify { param($p) Test-FileSignature $p }
    }
    Write-Output $true
}
catch {
    Write-Host "SIGNING FAILED: $($_.Exception.Message)"
    exit 1
}
