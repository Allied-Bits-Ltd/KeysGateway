#Requires -Version 7.3
<#
.SYNOPSIS
    Tests the installer translation tooling (setup/Localization/SetupMessages.psm1).
.DESCRIPTION
    Checks the shipped message set, every strict error with a crafted bad file, the per-key fallback to English, the
    byte-exact output (UTF-8 with BOM for .isl, without BOM for .msg, umlauts intact), the missing Inno Setup language
    mapping and, when ISCC is present, that Inno Setup accepts the generated Languages.iss and .isl files.
.PARAMETER IsccPath
    Inno Setup compiler. Default: C:\Libs\Inno Setup 6\ISCC.exe. Without it the compiler test is skipped.
#>
[CmdletBinding()]
param([string] $IsccPath = 'C:\Libs\Inno Setup 6\ISCC.exe')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$localization = Join-Path $PSScriptRoot '..' 'Localization'
Import-Module (Join-Path $localization 'SetupMessages.psm1') -Force

$failures = [System.Collections.Generic.List[string]]::new()
$utf8 = [System.Text.UTF8Encoding]::new($false)
$ae = [string][char]0xE4; $oe = [string][char]0xF6; $ue = [string][char]0xFC; $ss = [string][char]0xDF

function Check([string] $Name, [bool] $Condition, [string] $Detail = '') {
    if ($Condition) { Write-Host "  ok   $Name" }
    else { Write-Host "  FAIL $Name $Detail"; $script:failures.Add($Name) }
}

$root = Join-Path ([System.IO.Path]::GetTempPath()) ('kg-loc-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
$counter = 0

# A copy of the shipped set that a test can then damage; returns the directory.
function New-Set {
    $script:counter++
    $dir = Join-Path $root "set$script:counter"
    New-Item -ItemType Directory -Path $dir | Out-Null
    Copy-Item -Path (Join-Path $localization '*.arb') -Destination $dir
    return $dir
}
function Edit-File([string] $Dir, [string] $Name, [string] $Old, [string] $New) {
    $path = Join-Path $Dir $Name
    $text = [System.IO.File]::ReadAllText($path, $utf8)
    if (-not $text.Contains($Old)) { throw "Test setup: '$Old' not found in $Name." }
    [System.IO.File]::WriteAllText($path, $text.Replace($Old, $New), $utf8)
}
# Runs Test-SetupMessages on a directory; returns the error text ('' when it passed) and the warnings.
function Invoke-Test([string] $Dir) {
    $warnings = @()
    $error = ''
    try { Test-SetupMessages -Directory $Dir -WarningVariable warnings -WarningAction SilentlyContinue }
    catch { $error = $_.Exception.Message }
    return [pscustomobject]@{ Error = $error; Warnings = @($warnings | ForEach-Object { "$_" }) }
}
function Expect-Error([string] $Name, [string] $Dir, [string] $Pattern) {
    $r = Invoke-Test $Dir
    Check $Name ($r.Error -match $Pattern) "(error was: '$($r.Error)')"
}

try {
    Write-Host 'The shipped set'
    $r = Invoke-Test $localization
    Check 'the shipped set passes' ($r.Error -eq '') $r.Error
    Check 'the shipped set has no missing keys' ($r.Warnings.Count -eq 0) ($r.Warnings -join '; ')
    $all = Import-SetupMessages -Directory $localization
    Check 'English and German are loaded' ($all.ContainsKey('en') -and $all.ContainsKey('de'))
    Check 'every language has the same keys' ($all['en'].Count -eq $all['de'].Count -and $all['en'].Count -gt 20)
    Check 'German has umlauts' ($all['de']['CommonBackendPrompt'] -eq "Schl${ue}ssel-Backend")
    Check 'German has the umlaut in the delete text' ($all['de']['ShDataDirectoryNotRemoved'].Contains("L${oe}schen"))
    $commonDe = ($all['de'].Values -join '')
    Check 'German does not use ae/oe/ue transliterations' (-not ($commonDe -match 'Schluessel|Loeschen|ungueltig|fuer |Fuehren'))

    Write-Host 'Strict errors'
    $d = New-Set; [System.IO.File]::WriteAllBytes((Join-Path $d 'SetupMessages_de.arb'), [byte[]](0x7B, 0x22, 0xFF, 0xFE, 0x22, 0x7D))
    Expect-Error 'invalid UTF-8 is an error' $d 'UTF-8'
    $d = New-Set; [System.IO.File]::WriteAllBytes((Join-Path $d 'SetupMessages.arb'), [byte[]](0x7B, 0x7D, 0xC3))
    Expect-Error 'truncated UTF-8 sequence in the English file is an error' $d 'UTF-8'
    $d = New-Set; Edit-File $d 'SetupMessages_de.arb' '"CommonError"' '"CommonErrorX"'
    Expect-Error 'an unknown key in a translation is an error' $d 'CommonErrorX'
    $d = New-Set; Edit-File $d 'SetupMessages_de.arb' '"CommonPortRange": "Geben Sie einen Port von {Min} bis {Max} ein."' '"CommonPortRange": "Port {Min} bis {Max} {Bogus}"'
    Expect-Error 'an undeclared placeholder in a translation is an error' $d 'Bogus'
    $d = New-Set; Edit-File $d 'SetupMessages_de.arb' 'von {Min} bis {Max} ein' 'von {Min} bis ein'
    Expect-Error 'an unused placeholder in a translation is an error' $d 'Max'
    $d = New-Set; Edit-File $d 'SetupMessages.arb' '"CommonConfirmInstall": "Install KeysGateway into {Path}?"' '"CommonConfirmInstall": "Install into {Path} {Extra}?"'
    Expect-Error 'an undeclared placeholder in English is an error' $d 'Extra'
    $d = New-Set; Edit-File $d 'SetupMessages.arb' '"CommonConfirmInstall": "Install KeysGateway into {Path}?"' '"CommonConfirmInstall": "Install KeysGateway?"'
    Expect-Error 'a declared but unused placeholder in English is an error' $d 'Path'
    $d = New-Set; Edit-File $d 'SetupMessages_de.arb' '"CommonConfirmInstall": "KeysGateway in {Path} installieren?"' '"CommonConfirmInstall": "KeysGateway in {Path installieren?"'
    Expect-Error 'a malformed placeholder is an error' $d 'CommonConfirmInstall'
    $names = 1..10 | ForEach-Object { "P$_" }
    $text = ($names | ForEach-Object { "{$_}" }) -join ' '
    $meta = ($names | ForEach-Object { "`"$_`": { `"type`": `"String`" }" }) -join ', '
    $d = New-Set
    Edit-File $d 'SetupMessages.arb' '"WinStartServiceTask": "Start the service after installation",' "`"WinStartServiceTask`": `"$text`", `"@WinStartServiceTask`": { `"placeholders`": { $meta } },"
    Edit-File $d 'SetupMessages_de.arb' '"WinStartServiceTask": "Dienst nach der Installation starten",' "`"WinStartServiceTask`": `"$text`","
    Expect-Error 'more than nine placeholders in a Win key is an error' $d 'WinStartServiceTask.*(9|nine)'
    $d = New-Set; Edit-File $d 'SetupMessages_de.arb' '"CommonProductName": "KeysGateway"' '"CommonProductName": "Keys\tGateway"'
    Expect-Error 'a control character is an error' $d 'control'
    $d = New-Set; Edit-File $d 'SetupMessages_de.arb' '"CommonProductName": "KeysGateway"' '"CommonProductName": "Keys\u0007Gateway"'
    Expect-Error 'a bell character is an error' $d 'control'
    $d = New-Set; Edit-File $d 'SetupMessages_de.arb' '"@@locale": "de"' '"@@locale": "fr"'
    Expect-Error 'a @@locale that differs from the file name is an error' $d '@@locale'
    $d = New-Set; Edit-File $d 'SetupMessages_de.arb' '"@@locale": "de",' ''
    Expect-Error 'a missing @@locale is an error' $d '@@locale'
    $d = New-Set; Edit-File $d 'SetupMessages.arb' '"@@locale": "en"' '"@@locale": "de"'
    Expect-Error 'a reference file that is not English is an error' $d '@@locale'
    $d = New-Set; Rename-Item (Join-Path $d 'SetupMessages_de.arb') 'SetupMessages_DE.arb'
    Expect-Error 'a bad language code in a file name is an error' $d 'DE'
    $d = New-Set; Rename-Item (Join-Path $d 'SetupMessages_de.arb') 'SetupMessages_deu.arb'
    Expect-Error 'a three letter language code is an error' $d 'deu'
    $d = New-Set; Edit-File $d 'SetupMessages_de.arb' '"CommonError": "{Message}",' '"CommonError": "{Message}", "CommonError": "x",'
    Expect-Error 'a duplicate key is an error' $d 'CommonError'
    $d = New-Set; Edit-File $d 'SetupMessages_de.arb' '"CommonError": "{Message}",' '"CommonError": 5,'
    Expect-Error 'a value that is not a string is an error' $d 'CommonError'
    $d = New-Set; Edit-File $d 'SetupMessages_de.arb' '"@@locale": "de",' '"@@locale": "de" "x"'
    Expect-Error 'invalid JSON is an error' $d 'JSON'
    $d = New-Set; Edit-File $d 'SetupMessages_de.arb' '"CommonProductName": "KeysGateway"' '"CommonProductName": ""'
    Expect-Error 'an empty text is an error' $d 'CommonProductName'
    $d = New-Set; Edit-File $d 'SetupMessages.arb' '"CommonProductName": "KeysGateway"' '"Bogus": "x"'
    Expect-Error 'a key without a Win, Sh or Common prefix is an error' $d 'Bogus'
    $d = New-Set; Edit-File $d 'SetupMessages_de.arb' '"CommonProductName": "KeysGateway"' '"CommonProductName": "Keys\\Gateway"'
    Expect-Error 'a backslash in a shell-visible text is an error' $d 'backslash'
    $d = New-Set; Remove-Item (Join-Path $d 'SetupMessages.arb')
    Expect-Error 'a missing English file is an error' $d 'SetupMessages\.arb'
    $d = Join-Path $root 'does-not-exist'
    Expect-Error 'a missing directory is an error' $d 'does-not-exist'

    Write-Host 'Fallback to English'
    $d = New-Set
    Edit-File $d 'SetupMessages_de.arb' '"CommonDataDirectoryPrompt": "Datenverzeichnis",' ''
    $r = Invoke-Test $d
    Check 'a missing German key passes' ($r.Error -eq '') $r.Error
    Check 'a missing German key is a warning naming key and language' (@($r.Warnings | Where-Object { $_ -match 'CommonDataDirectoryPrompt' -and $_ -match 'de' }).Count -eq 1) ($r.Warnings -join '; ')
    $m = Import-SetupMessages -Directory $d -WarningAction SilentlyContinue
    Check 'Import falls back to English for the key' ($m['de']['CommonDataDirectoryPrompt'] -eq 'Data directory')
    Check 'Import keeps the German text of other keys' ($m['de']['CommonInstallDirectoryPrompt'] -eq 'Installationsverzeichnis')
    $out = Join-Path $root 'out-fallback'
    $null = Export-ShellMessages -Directory $d -OutDir $out
    $msg = [System.IO.File]::ReadAllText((Join-Path $out 'messages' 'de.msg'), $utf8)
    Check 'the .msg has the English text for the missing key' ($msg.Contains("`nCommonDataDirectoryPrompt=Data directory`n"))
    $null = Export-InnoMessages -Directory $d -OutDir $out
    $isl = [System.IO.File]::ReadAllText((Join-Path $out 'SetupMessages_de.isl'), $utf8)
    Check 'the .isl has the English text for the missing key' ($isl.Contains('CommonDataDirectoryPrompt=Data directory'))
    # A language with only a few keys: every other key comes from English.
    $d = New-Set
    [System.IO.File]::WriteAllText((Join-Path $d 'SetupMessages_fr.arb'), '{ "@@locale": "fr", "CommonDataDirectoryPrompt": "Repertoire" }', $utf8)
    $m = Import-SetupMessages -Directory $d -WarningAction SilentlyContinue
    Check 'a language with one key has all keys' ($m['fr'].Count -eq $m['en'].Count)
    Check 'a language with one key uses English for the rest' ($m['fr']['CommonError'] -eq '{Message}' -and $m['fr']['CommonProductName'] -eq 'KeysGateway')

    Write-Host 'Inno Setup output'
    $out = Join-Path $root 'out-inno'
    $iss = Export-InnoMessages -OutDir $out
    $islBytes = [System.IO.File]::ReadAllBytes((Join-Path $out 'SetupMessages_de.isl'))
    Check '.isl starts with a UTF-8 byte order mark' ($islBytes.Length -gt 3 -and $islBytes[0] -eq 0xEF -and $islBytes[1] -eq 0xBB -and $islBytes[2] -eq 0xBF)
    $islText = $utf8.GetString($islBytes, 3, $islBytes.Length - 3)
    Check '.isl has a [CustomMessages] section' ($islText.StartsWith('[CustomMessages]'))
    Check '.isl uses CRLF' ($islText.Contains("`r`n") -and -not ($islText -match '(?<!\r)\n'))
    $umlautLine = "CommonBackendPrompt=Schl${ue}ssel-Backend"
    Check '.isl has the umlaut line byte-exact' (($islText -split "`r`n") -contains $umlautLine)
    $expectedBytes = $utf8.GetBytes($umlautLine)
    $found = $false
    for ($i = 0; $i -le $islBytes.Length - $expectedBytes.Length; $i++) {
        if ($islBytes[$i] -eq $expectedBytes[0]) {
            $same = $true
            for ($j = 1; $j -lt $expectedBytes.Length; $j++) { if ($islBytes[$i + $j] -ne $expectedBytes[$j]) { $same = $false; break } }
            if ($same) { $found = $true; break }
        }
    }
    Check '.isl contains the UTF-8 bytes of the umlaut line' $found
    Check '.isl has ue as C3 BC' ($islBytes -contains 0xC3 -and $islBytes -contains 0xBC)
    Check '.isl has Win and Common keys, no Sh keys' ($islText.Contains('WinStartServiceTask=') -and $islText.Contains('CommonError=') -and -not $islText.Contains('ShUsage='))
    Check '.isl converts placeholders to %1 %2 in declared order' ($islText.Contains("CommonPortRange=Geben Sie einen Port von %1 bis %2 ein."))
    Check '.isl converts a single placeholder' ($islText.Contains('CommonConfirmInstall=KeysGateway in %1 installieren?'))
    $enIsl = [System.IO.File]::ReadAllText((Join-Path $out 'SetupMessages_en.isl'), $utf8)
    Check 'the English .isl exists' ($enIsl.Contains('CommonPortRange=Enter a port from %1 to %2.'))
    $lang = [System.IO.File]::ReadAllText($iss, $utf8)
    Check 'Languages.iss has a [Languages] section' ($lang.Contains('[Languages]'))
    $lines = @($lang -split "`r?`n" | Where-Object { $_ -like 'Name:*' })
    Check 'Languages.iss lists English first' ($lines.Count -ge 2 -and $lines[0] -like 'Name: "en"; MessagesFile: "compiler:Default.isl,*SetupMessages_en.isl"')
    Check 'Languages.iss maps German to Inno German.isl' (@($lines | Where-Object { $_ -like 'Name: "de"; MessagesFile: "compiler:Languages\German.isl,*SetupMessages_de.isl"' }).Count -eq 1)
    # Escaping: percent sign and newline.
    $d = New-Set
    Edit-File $d 'SetupMessages.arb' '"WinStartServiceTask": "Start the service after installation"' '"WinStartServiceTask": "100% done {Count}\nNext", "@WinStartServiceTask": { "placeholders": { "Count": { "type": "int" } } }'
    Edit-File $d 'SetupMessages_de.arb' '"WinStartServiceTask": "Dienst nach der Installation starten"' '"WinStartServiceTask": "100% fertig {Count}\nWeiter"'
    $out2 = Join-Path $root 'out-escape'
    $null = Export-InnoMessages -Directory $d -OutDir $out2
    $esc = [System.IO.File]::ReadAllText((Join-Path $out2 'SetupMessages_de.isl'), $utf8)
    Check 'percent becomes %% and newline %n' ($esc.Contains('WinStartServiceTask=100%% fertig %1%nWeiter'))
    $null = Export-ShellMessages -Directory $d -OutDir $out2
    $escMsg = [System.IO.File]::ReadAllText((Join-Path $out2 'messages' 'de.msg'), $utf8)
    Check 'the .msg does not contain Win keys' (-not $escMsg.Contains('WinStartServiceTask='))
    # No Inno language file for a language.
    $d = New-Set
    [System.IO.File]::WriteAllText((Join-Path $d 'SetupMessages_xx.arb'), '{ "@@locale": "xx" }', $utf8)
    $r = Invoke-Test $d
    Check 'an unmapped language passes the message test' ($r.Error -eq '') $r.Error
    $unmapped = ''
    try { $null = Export-InnoMessages -Directory $d -OutDir (Join-Path $root 'out-unmapped') -WarningAction SilentlyContinue } catch { $unmapped = $_.Exception.Message }
    Check 'an unmapped language fails the Inno export with a clear message' ($unmapped -match "'xx'" -and $unmapped -match 'Inno')
    $null = Export-ShellMessages -Directory $d -OutDir (Join-Path $root 'out-unmapped') -WarningAction SilentlyContinue
    Check 'an unmapped language still gets a .msg' (Test-Path -LiteralPath (Join-Path $root 'out-unmapped' 'messages' 'xx.msg'))

    Write-Host 'Shell output'
    $out = Join-Path $root 'out-shell'
    $dir = Export-ShellMessages -OutDir $out
    $msgPath = Join-Path $dir 'de.msg'
    $msgBytes = [System.IO.File]::ReadAllBytes($msgPath)
    Check '.msg has no byte order mark' ($msgBytes.Length -gt 3 -and -not ($msgBytes[0] -eq 0xEF -and $msgBytes[1] -eq 0xBB))
    $msgText = $utf8.GetString($msgBytes)
    Check '.msg uses LF only' (-not $msgText.Contains("`r"))
    Check '.msg has Sh and Common keys, no Win keys' ($msgText.Contains('ShUsage=') -and $msgText.Contains('CommonError=') -and -not $msgText.Contains('WinStartServiceTask='))
    Check '.msg keeps {Name} placeholders' ($msgText.Contains('CommonPortRange=Geben Sie einen Port von {Min} bis {Max} ein.'))
    Check '.msg writes a newline as backslash n' ($msgText.Contains("ShDataDirectoryNotRemoved=Das Datenverzeichnis {Path} wurde nicht entfernt.\nL${oe}schen Sie es selbst, wenn Sie es nicht mehr ben${oe}tigen."))
    Check '.msg has the umlauts as UTF-8' ($msgText.Contains("CommonBackendPrompt=Schl${ue}ssel-Backend") -and ($msgBytes -contains 0xC3))
    $enText = [System.IO.File]::ReadAllText((Join-Path $dir 'en.msg'), $utf8)
    Check 'en.msg exists and is English' ($enText.Contains('CommonBackendPrompt=Key backend'))
    Check '.msg has exactly the Sh and Common keys' (($msgText -split "`n" | Where-Object { $_ }).Count -eq ($all['en'].Keys | Where-Object { $_ -like 'Sh*' -or $_ -like 'Common*' }).Count)

    Write-Host 'Inno Setup compiler'
    if (Test-Path -LiteralPath $IsccPath) {
        $work = Join-Path $root 'iscc'
        New-Item -ItemType Directory -Path $work | Out-Null
        $null = Export-InnoMessages -OutDir (Join-Path $work 'gen')
        $script = @"
[Setup]
AppName=Localization Test
AppVersion=1.0
DefaultDirName={autopf}\LocalizationTest
OutputDir=$work\out
OutputBaseFilename=loctest
Compression=none
PrivilegesRequired=lowest

#include "gen\Languages.iss"

[Tasks]
Name: "ports"; Description: "{cm:CommonPortRange,1,65535}"
Name: "confirm"; Description: "{cm:CommonConfirmInstall,C:\Test}"

[Code]
function InitializeSetup: Boolean;
begin
  Result := CustomMessage('CommonPortRange') <> '';
end;
"@
        [System.IO.File]::WriteAllText((Join-Path $work 'test.iss'), $script, $utf8)
        $output = & $IsccPath (Join-Path $work 'test.iss') 2>&1 | Out-String
        Check 'ISCC compiles a script that includes the generated files' ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath (Join-Path $work 'out' 'loctest.exe'))) $output
        $innoDir = Split-Path -Parent $IsccPath
        $mapping = ''
        try { Test-InnoLanguageFiles -InnoDirectory $innoDir -WarningAction SilentlyContinue } catch { $mapping = $_.Exception.Message }
        Check 'every translated language has its Inno message file in the installed Inno Setup' ($mapping -eq '') $mapping
        $fakeInno = Join-Path $root 'fake-inno'
        New-Item -ItemType Directory -Path $fakeInno | Out-Null
        Copy-Item -LiteralPath (Join-Path $innoDir 'Default.isl') -Destination $fakeInno
        $mapping = ''
        try { Test-InnoLanguageFiles -InnoDirectory $fakeInno -WarningAction SilentlyContinue } catch { $mapping = $_.Exception.Message }
        Check 'a translated language without its Inno message file fails the mapping check' ($mapping -match "'de'" -and $mapping -match 'German\.isl') $mapping
    }
    else {
        Write-Host "  skip ISCC not found at $IsccPath"
    }
}
finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}

# Windows PowerShell 5.1 reads a script without a BOM in the ANSI code page, so a script with non-ASCII text needs one;
# the installer test also requires it of kg-setup.ps1, which the installers run with Windows PowerShell.
$setupRoot = Split-Path -Parent $PSScriptRoot
foreach ($script in Get-ChildItem -LiteralPath $setupRoot -Recurse -File -Include '*.ps1', '*.psm1', '*.psd1') {
    $bytes = [System.IO.File]::ReadAllBytes($script.FullName)
    $hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
    $nonAscii = @($bytes | Where-Object { $_ -gt 127 }).Count -gt 0
    $relative = [System.IO.Path]::GetRelativePath($setupRoot, $script.FullName)
    if ($nonAscii -or $script.Name -eq 'kg-setup.ps1') {
        Check "$relative is UTF-8 with a BOM" $hasBom
    }
}

if ($failures.Count -gt 0) {
    Write-Host "FAILED: $($failures.Count) check(s): $($failures -join '; ')"
    exit 1
}
Write-Host 'All localization checks passed.'
exit 0
