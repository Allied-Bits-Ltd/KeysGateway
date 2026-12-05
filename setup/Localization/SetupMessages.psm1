#Requires -Version 7.3
<#
.SYNOPSIS
    Reads, checks and converts the installer translations (SetupMessages*.arb).
.DESCRIPTION
    SetupMessages.arb is the English reference (with @key metadata that declares the placeholders);
    SetupMessages_<lang>.arb are the translations (plain key/text, no metadata). <lang> is "ll" or "ll_CC".
    Keys start with Win (Inno Setup only), Sh (shell scripts only) or Common (both). Placeholders are {Name}.
    A key that a translation lacks falls back to the English text (a warning, not an error); the generated files
    therefore always have every key.
      Test-SetupMessages    checks the files (strict errors throw; missing keys are warnings)
      Import-SetupMessages  language -> key -> text, with the fallback applied
      Export-InnoMessages   SetupMessages_<lang>.isl (UTF-8 with BOM) and Languages.iss for Inno Setup
      Export-ShellMessages  messages/<lang>.msg (UTF-8, no BOM, Key=text, a newline written as \n)
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:DefaultDirectory = $PSScriptRoot
$script:LanguagePattern = '^[a-z]{2}(_[A-Z]{2})?$'
$script:KeyPattern = '^(Win|Sh|Common)[A-Za-z0-9]+$'
$script:PlaceholderPattern = '\{([A-Za-z][A-Za-z0-9]*)\}'

# Inno Setup's message file for each language code. A language that is not here fails the Windows build; add it
# (Inno Setup 6.3 ships these in its Languages folder; Test-InnoLanguageFiles checks the table against an installation).
$script:InnoLanguageFiles = @{
    'en'    = 'compiler:Default.isl'
    'bg'    = 'compiler:Languages\Bulgarian.isl'
    'ca'    = 'compiler:Languages\Catalan.isl'
    'co'    = 'compiler:Languages\Corsican.isl'
    'cs'    = 'compiler:Languages\Czech.isl'
    'da'    = 'compiler:Languages\Danish.isl'
    'de'    = 'compiler:Languages\German.isl'
    'es'    = 'compiler:Languages\Spanish.isl'
    'fi'    = 'compiler:Languages\Finnish.isl'
    'fr'    = 'compiler:Languages\French.isl'
    'he'    = 'compiler:Languages\Hebrew.isl'
    'hu'    = 'compiler:Languages\Hungarian.isl'
    'hy'    = 'compiler:Languages\Armenian.isl'
    'is'    = 'compiler:Languages\Icelandic.isl'
    'it'    = 'compiler:Languages\Italian.isl'
    'ja'    = 'compiler:Languages\Japanese.isl'
    'ko'    = 'compiler:Languages\Korean.isl'
    'nl'    = 'compiler:Languages\Dutch.isl'
    'no'    = 'compiler:Languages\Norwegian.isl'
    'pl'    = 'compiler:Languages\Polish.isl'
    'pt'    = 'compiler:Languages\Portuguese.isl'
    'pt_BR' = 'compiler:Languages\BrazilianPortuguese.isl'
    'ru'    = 'compiler:Languages\Russian.isl'
    'sk'    = 'compiler:Languages\Slovak.isl'
    'sl'    = 'compiler:Languages\Slovenian.isl'
    'sv'    = 'compiler:Languages\Swedish.isl'
    'ta'    = 'compiler:Languages\Tamil.isl'
    'tr'    = 'compiler:Languages\Turkish.isl'
    'uk'    = 'compiler:Languages\Ukrainian.isl'
    'zh_CN' = 'compiler:Languages\ChineseSimplified.isl'
}

$script:StrictUtf8 = [System.Text.UTF8Encoding]::new($false, $true)
$script:Utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$script:Utf8Bom = [System.Text.UTF8Encoding]::new($true)

function Get-PlaceholderNames([string] $Text) {
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($m in [regex]::Matches($Text, $script:PlaceholderPattern)) {
        if (-not $names.Contains($m.Groups[1].Value)) { $names.Add($m.Groups[1].Value) }
    }
    return , $names
}

# Reads one .arb file strictly. Returns $null (after adding to $Errors) when the file cannot be read at all.
# Otherwise: Locale, Texts (ordered key -> text, file order), Meta (key -> declared placeholder names, in order).
function Read-ArbFile([string] $Path, [System.Collections.Generic.List[string]] $Errors) {
    $name = Split-Path -Leaf $Path
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    try { $content = $script:StrictUtf8.GetString($bytes) }
    catch { $Errors.Add("${name}: the file is not valid UTF-8."); return $null }
    if ($content.Length -gt 0 -and $content[0] -eq [char]0xFEFF) { $content = $content.Substring(1) }
    try { $doc = [System.Text.Json.JsonDocument]::Parse($content) }
    catch { $Errors.Add("${name}: invalid JSON: $($_.Exception.Message)"); return $null }
    try {
        if ($doc.RootElement.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
            $Errors.Add("${name}: the top level must be a JSON object."); return $null
        }
        $file = [pscustomobject]@{ Name = $name; Locale = $null; Texts = [ordered]@{}; Meta = [ordered]@{} }
        $seen = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($property in $doc.RootElement.EnumerateObject()) {
            $key = $property.Name
            if (-not $seen.Add($key)) { $Errors.Add("${name}: duplicate key '$key'."); continue }
            $value = $property.Value
            if ($key -eq '@@locale') {
                if ($value.ValueKind -eq [System.Text.Json.JsonValueKind]::String) { $file.Locale = $value.GetString() }
                else { $Errors.Add("${name}: @@locale must be a string.") }
            }
            elseif ($key.StartsWith('@@')) { continue }
            elseif ($key.StartsWith('@')) {
                $declared = [System.Collections.Generic.List[string]]::new()
                if ($value.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { $Errors.Add("${name}: the metadata '$key' must be an object."); continue }
                foreach ($entry in $value.EnumerateObject()) {
                    if ($entry.Name -ne 'placeholders') { continue }
                    if ($entry.Value.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { $Errors.Add("${name}: 'placeholders' of '$key' must be an object."); continue }
                    foreach ($p in $entry.Value.EnumerateObject()) {
                        if ($p.Name -notmatch '^[A-Za-z][A-Za-z0-9]*$') { $Errors.Add("${name}: '$key' declares the invalid placeholder name '$($p.Name)'.") }
                        else { $declared.Add($p.Name) }
                    }
                }
                $file.Meta[$key.Substring(1)] = $declared
            }
            else {
                if ($value.ValueKind -ne [System.Text.Json.JsonValueKind]::String) { $Errors.Add("${name}: the value of '$key' must be a string."); continue }
                $file.Texts[$key] = $value.GetString()
            }
        }
        return $file
    }
    finally { $doc.Dispose() }
}

# Checks one text (characters, braces, placeholder syntax); returns the placeholder names found.
function Test-MessageText([string] $File, [string] $Key, [string] $Text, [System.Collections.Generic.List[string]] $Errors) {
    if ($Text.Length -eq 0) { $Errors.Add("${File}: the text of '$Key' is empty.") }
    foreach ($c in $Text.ToCharArray()) {
        if (([int] $c -lt 0x20 -and $c -ne "`n") -or [int] $c -eq 0x7F) {
            $Errors.Add("${File}: the text of '$Key' contains the control character U+$(([int] $c).ToString('X4')).")
            break
        }
    }
    $rest = [regex]::Replace($Text, $script:PlaceholderPattern, '')
    if ($rest.Contains('{') -or $rest.Contains('}')) {
        $Errors.Add("${File}: the text of '$Key' has a '{' or '}' that is not part of a {Name} placeholder.")
    }
    if (($Key -like 'Sh*' -or $Key -like 'Common*') -and $Text.Contains('\')) {
        $Errors.Add("${File}: the text of '$Key' contains a backslash, which the shell message files do not support.")
    }
    return , (Get-PlaceholderNames $Text)
}

# Loads and checks the whole set. Result: Errors, Warnings, Languages (en first), Messages (lang -> ordered key -> text
# with the English fallback), Placeholders (key -> declared names in the English order).
function Get-SetupData([string] $Directory) {
    $errors = [System.Collections.Generic.List[string]]::new()
    $warnings = [System.Collections.Generic.List[string]]::new()
    $result = [pscustomobject]@{ Errors = $errors; Warnings = $warnings; Languages = @(); Messages = $null; Placeholders = $null }
    if (-not (Test-Path -LiteralPath $Directory -PathType Container)) {
        $errors.Add("The message directory '$Directory' does not exist.")
        return $result
    }
    $referencePath = Join-Path $Directory 'SetupMessages.arb'
    if (-not (Test-Path -LiteralPath $referencePath -PathType Leaf)) {
        $errors.Add("The English reference file SetupMessages.arb is missing in '$Directory'.")
        return $result
    }

    # --- English reference.
    $reference = Read-ArbFile $referencePath $errors
    $placeholders = [ordered]@{}
    if ($null -ne $reference) {
        if ($reference.Locale -ne 'en') { $errors.Add("SetupMessages.arb: @@locale must be 'en' (it is '$($reference.Locale)').") }
        foreach ($key in $reference.Texts.Keys) {
            if ($key -notmatch $script:KeyPattern) { $errors.Add("SetupMessages.arb: the key '$key' must start with Win, Sh or Common and have only letters and digits."); continue }
            $found = Test-MessageText 'SetupMessages.arb' $key $reference.Texts[$key] $errors
            $declared = [System.Collections.Generic.List[string]]::new()
            if ($reference.Meta.Contains($key)) { $declared = $reference.Meta[$key] }
            foreach ($n in $found) { if ($declared -notcontains $n) { $errors.Add("SetupMessages.arb: '$key' uses the undeclared placeholder {$n}.") } }
            foreach ($n in $declared) { if ($found -notcontains $n) { $errors.Add("SetupMessages.arb: '$key' declares the placeholder {$n} but does not use it.") } }
            if (($key -like 'Win*' -or $key -like 'Common*') -and $declared.Count -gt 9) {
                $errors.Add("SetupMessages.arb: '$key' has $($declared.Count) placeholders; Inno Setup allows at most 9 (%1 to %9).")
            }
            $placeholders[$key] = $declared
        }
        foreach ($key in $reference.Meta.Keys) {
            if (-not $reference.Texts.Contains($key)) { $errors.Add("SetupMessages.arb: the metadata '@$key' belongs to an unknown key.") }
        }
    }

    # --- Translations.
    $translations = [ordered]@{}
    $files = @(Get-ChildItem -LiteralPath $Directory -File -Filter 'SetupMessages_*.arb' | Sort-Object Name)
    foreach ($f in $files) {
        $lang = $f.BaseName.Substring('SetupMessages_'.Length)
        if ($lang -cnotmatch $script:LanguagePattern) {
            $errors.Add("$($f.Name): '$lang' is not a language code (use ll or ll_CC, for example de or pt_BR).")
            continue
        }
        if ($lang -eq 'en') { $errors.Add("$($f.Name): English is SetupMessages.arb; there is no SetupMessages_en.arb."); continue }
        $file = Read-ArbFile $f.FullName $errors
        if ($null -eq $file) { continue }
        if ($file.Locale -ne $lang) { $errors.Add("$($f.Name): @@locale must be '$lang' (it is '$($file.Locale)'); a missing or different @@locale is an error.") }
        foreach ($key in $file.Texts.Keys) {
            if ($null -eq $reference -or -not $reference.Texts.Contains($key)) {
                $errors.Add("$($f.Name): unknown key '$key' (it is not in SetupMessages.arb).")
                continue
            }
            $found = Test-MessageText $f.Name $key $file.Texts[$key] $errors
            $declared = $placeholders[$key]
            if ($null -eq $declared) { continue }
            foreach ($n in $found) { if ($declared -notcontains $n) { $errors.Add("$($f.Name): '$key' uses the undeclared placeholder {$n}.") } }
            foreach ($n in $declared) { if ($found -notcontains $n) { $errors.Add("$($f.Name): '$key' does not use the placeholder {$n} of the English text.") } }
        }
        foreach ($key in $file.Meta.Keys) {
            if ($null -eq $reference -or -not $reference.Texts.Contains($key)) { $errors.Add("$($f.Name): the metadata '@$key' belongs to an unknown key.") }
        }
        $translations[$lang] = $file
    }

    if ($errors.Count -gt 0 -or $null -eq $reference) { return $result }

    # --- Fallback to English per key.
    $messages = [ordered]@{}
    $messages['en'] = [ordered]@{}
    foreach ($key in $reference.Texts.Keys) { $messages['en'][$key] = $reference.Texts[$key] }
    foreach ($lang in $translations.Keys) {
        $merged = [ordered]@{}
        foreach ($key in $reference.Texts.Keys) {
            if ($translations[$lang].Texts.Contains($key)) { $merged[$key] = $translations[$lang].Texts[$key] }
            else {
                $merged[$key] = $reference.Texts[$key]
                $warnings.Add("Language '$lang': no translation for '$key'; the English text is used.")
            }
        }
        $messages[$lang] = $merged
    }
    $result.Messages = $messages
    $result.Placeholders = $placeholders
    $result.Languages = @($messages.Keys)
    return $result
}

# Throws for errors, shows the warnings (unless -Quiet), returns the data.
function Resolve-SetupData([string] $Directory, [bool] $Quiet) {
    $data = Get-SetupData $Directory
    if ($data.Errors.Count -gt 0) {
        throw ("The installer messages are invalid:`n" + (($data.Errors | ForEach-Object { "  - $_" }) -join "`n"))
    }
    if (-not $Quiet) { foreach ($w in $data.Warnings) { Write-Warning $w } }
    return $data
}

function Test-SetupMessages {
    <#
    .SYNOPSIS
        Checks the installer translation files; throws on a strict error, warns about a missing key.
    #>
    [CmdletBinding()]
    param([string] $Directory = $script:DefaultDirectory)
    $null = Resolve-SetupData $Directory $false
}

function Import-SetupMessages {
    <#
    .SYNOPSIS
        Returns a hashtable language -> key -> text; a missing key has the English text.
    #>
    [CmdletBinding()]
    param([string] $Directory = $script:DefaultDirectory)
    $data = Resolve-SetupData $Directory $false
    $table = @{}
    foreach ($lang in $data.Messages.Keys) { $table[$lang] = @{} + $data.Messages[$lang] }
    return $table
}

function Remove-GeneratedFiles([string] $Directory, [string] $Filter) {
    if (Test-Path -LiteralPath $Directory) {
        Get-ChildItem -LiteralPath $Directory -File -Filter $Filter | Remove-Item -Force
    }
}

function Export-InnoMessages {
    <#
    .SYNOPSIS
        Writes SetupMessages_<lang>.isl and Languages.iss into OutDir; returns the path of Languages.iss.
    .PARAMETER IslPathPrefix
        The directory the Languages.iss entries name for the .isl files. Default: OutDir (absolute).
    #>
    [CmdletBinding()]
    param(
        [string] $Directory = $script:DefaultDirectory,
        [Parameter(Mandatory)] [string] $OutDir,
        [string] $IslPathPrefix
    )
    $data = Resolve-SetupData $Directory $true
    foreach ($lang in $data.Languages) {
        if (-not $script:InnoLanguageFiles.ContainsKey($lang)) {
            throw "No Inno Setup language file is known for the language '$lang'. Add it to the InnoLanguageFiles table in setup/Localization/SetupMessages.psm1 (Inno Setup's Languages folder has the available ones)."
        }
    }
    $OutDir = [System.IO.Path]::GetFullPath($OutDir)
    if (-not $IslPathPrefix) { $IslPathPrefix = $OutDir }
    if ($IslPathPrefix.Contains(',') -or $IslPathPrefix.Contains('"')) {
        throw "The path '$IslPathPrefix' contains a comma or a quote, which Inno Setup's MessagesFile cannot take."
    }
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    Remove-GeneratedFiles $OutDir 'SetupMessages_*.isl'

    $entries = [System.Collections.Generic.List[string]]::new()
    foreach ($lang in $data.Languages) {
        $lines = [System.Collections.Generic.List[string]]::new()
        $lines.Add('[CustomMessages]')
        foreach ($key in $data.Messages[$lang].Keys) {
            if ($key -notlike 'Win*' -and $key -notlike 'Common*') { continue }
            $text = ([string] $data.Messages[$lang][$key]).Replace('%', '%%')
            $index = 0
            foreach ($name in $data.Placeholders[$key]) {
                $index++
                $text = $text.Replace('{' + $name + '}', '%' + $index)
            }
            $text = $text.Replace("`n", '%n')
            $lines.Add("$key=$text")
        }
        $file = "SetupMessages_$lang.isl"
        [System.IO.File]::WriteAllText((Join-Path $OutDir $file), (($lines -join "`r`n") + "`r`n"), $script:Utf8Bom)
        $entries.Add('Name: "' + $lang + '"; MessagesFile: "' + $script:InnoLanguageFiles[$lang] + ',' + (Join-Path $IslPathPrefix $file) + '"')
    }
    $iss = Join-Path $OutDir 'Languages.iss'
    $header = '; Generated by setup/Localization/SetupMessages.psm1. Do not edit.'
    [System.IO.File]::WriteAllText($iss, (($header, '[Languages]') + $entries -join "`r`n") + "`r`n", $script:Utf8Bom)
    return $iss
}

function Export-ShellMessages {
    <#
    .SYNOPSIS
        Writes messages/<lang>.msg below OutDir; returns the messages directory.
    #>
    [CmdletBinding()]
    param(
        [string] $Directory = $script:DefaultDirectory,
        [Parameter(Mandatory)] [string] $OutDir
    )
    $data = Resolve-SetupData $Directory $true
    $messagesDir = Join-Path ([System.IO.Path]::GetFullPath($OutDir)) 'messages'
    New-Item -ItemType Directory -Path $messagesDir -Force | Out-Null
    Remove-GeneratedFiles $messagesDir '*.msg'
    foreach ($lang in $data.Languages) {
        $lines = foreach ($key in $data.Messages[$lang].Keys) {
            if ($key -notlike 'Sh*' -and $key -notlike 'Common*') { continue }
            "$key=" + ([string] $data.Messages[$lang][$key]).Replace("`n", '\n')
        }
        [System.IO.File]::WriteAllText((Join-Path $messagesDir "$lang.msg"), (($lines -join "`n") + "`n"), $script:Utf8NoBom)
    }
    return $messagesDir
}

function Test-InnoLanguageFiles {
    <#
    .SYNOPSIS
        Checks the InnoLanguageFiles table against an Inno Setup installation: every language that has a translation
        must map to a message file that exists (an error); table entries whose file is missing are warnings.
    .PARAMETER InnoDirectory
        The Inno Setup folder (the one with ISCC.exe and Default.isl).
    #>
    [CmdletBinding()]
    param(
        [string] $Directory = $script:DefaultDirectory,
        [Parameter(Mandatory)] [string] $InnoDirectory
    )
    $data = Resolve-SetupData $Directory $true
    $errors = [System.Collections.Generic.List[string]]::new()
    foreach ($lang in ($script:InnoLanguageFiles.Keys | Sort-Object)) {
        $file = Join-Path $InnoDirectory ($script:InnoLanguageFiles[$lang] -replace '^compiler:', '')
        $exists = Test-Path -LiteralPath $file -PathType Leaf
        if ($data.Languages -contains $lang) {
            if (-not $exists) { $errors.Add("The language '$lang' needs $file, which this Inno Setup installation does not have.") }
        }
        elseif (-not $exists) {
            Write-Warning "The InnoLanguageFiles entry '$lang' names $file, which this Inno Setup installation does not have."
        }
    }
    foreach ($lang in $data.Languages) {
        if (-not $script:InnoLanguageFiles.ContainsKey($lang)) {
            $errors.Add("No Inno Setup language file is known for the language '$lang'. Add it to the InnoLanguageFiles table in setup/Localization/SetupMessages.psm1.")
        }
    }
    if ($errors.Count -gt 0) { throw ($errors -join "`n") }
}

Export-ModuleMember -Function Test-SetupMessages, Import-SetupMessages, Export-InnoMessages, Export-ShellMessages, Test-InnoLanguageFiles
