#Requires -Version 7.3
<#
.SYNOPSIS
    Makes the Windows installers (Inno Setup): artifacts/packages/KeysGateway-<version>-<rid>-setup.exe.
.DESCRIPTION
    Called by setup/build.ps1 for -Packages windows. For each Windows runtime identifier the stage
    (<StageRoot>/<rid>) is compiled with KeysGateway.iss. The translations are generated from
    setup/Localization/SetupMessages*.arb, and the license page text from LICENSE.md, into
    <ArtifactsDir>/obj/windows-setup (nothing generated is committed).
    When the stage was signed (build-manifest.json "signed": true), Inno Setup signs setup.exe and the uninstaller with
    setup/sign.ps1 -Require; an unsigned stage gives an unsigned installer.
.PARAMETER InnoSetupPath
    Inno Setup's folder or ISCC.exe (see Find-KgInnoCompiler in setup/Common/KgBuild.psm1 for the default search).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $StageRoot,
    [Parameter(Mandatory)][string[]] $Rids,
    [Parameter(Mandatory)][string] $Version,
    [Parameter(Mandatory)][string] $PackagesDir,
    [Parameter(Mandatory)][string] $ArtifactsDir,
    [string] $InnoSetupPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-LicenseText([string] $Markdown) {
    <# Plain text for Inno Setup's license page: headings, emphasis, code marks and link brackets removed. #>
    $lines = foreach ($line in ($Markdown -split "`r?`n")) {
        $text = $line
        if ($text -match '^\s*-{3,}\s*$') { $text = '-' * 72 }
        $text = $text -replace '^#{1,6}\s+', ''
        $text = $text -replace '\*\*([^*]+)\*\*', '$1'
        $text = $text -replace '(?<![\w*])\*([^*\s][^*]*)\*(?![\w*])', '$1'
        $text = $text -replace '`([^`]+)`', '$1'
        $text = $text -replace '<(https?://[^>]+)>', '$1'
        $text = $text -replace '\[([^\]]+)\]\((https?://[^)]+)\)', '$1 ($2)'
        $text
    }
    return ($lines -join "`r`n").TrimEnd() + "`r`n"
}

try {
    Import-Module (Join-Path $PSScriptRoot '..' 'Common' 'KgBuild.psm1') -Force
    Import-Module (Join-Path $PSScriptRoot '..' 'Localization' 'SetupMessages.psm1') -Force
    $repo = Get-KgRepoRoot
    $iscc = Find-KgInnoCompiler -InnoSetupPath $InnoSetupPath
    Test-InnoLanguageFiles -InnoDirectory (Split-Path -Parent $iscc)

    $work = Join-Path ([System.IO.Path]::GetFullPath($ArtifactsDir)) 'obj' 'windows-setup'
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $languages = Export-InnoMessages -OutDir (Join-Path $work 'localization')
    $license = Join-Path $work 'License.txt'
    $licenseText = ConvertTo-LicenseText ([System.IO.File]::ReadAllText((Join-Path $repo 'LICENSE.md')))
    [System.IO.File]::WriteAllText($license, $licenseText, [System.Text.UTF8Encoding]::new($true))

    $script = Join-Path $PSScriptRoot 'KeysGateway.iss'
    $numeric = ($Version -split '-')[0]
    $packagesFull = [System.IO.Path]::GetFullPath($PackagesDir)
    New-Item -ItemType Directory -Path $packagesFull -Force | Out-Null
    foreach ($rid in $Rids) {
        if (-not (Test-KgWindowsRid $rid)) { throw "'$rid' is not a Windows runtime identifier." }
        $stage = [System.IO.Path]::GetFullPath((Join-Path $StageRoot $rid))
        Assert-KgStage -Stage $stage -Rid $rid -Version $Version
        $manifest = Get-Content -LiteralPath (Join-Path $stage 'build-manifest.json') -Raw | ConvertFrom-Json
        $innoArch = switch ($rid) { 'win-x64' { 'x64os' } 'win-arm64' { 'arm64' } default { throw "No Inno Setup architecture for '$rid'." } }
        $baseName = "KeysGateway-$Version-$rid-setup"
        $arguments = @(
            "/DAppVersion=$Version", "/DNumericVersion=$numeric", "/DInnoArch=$innoArch", "/DStageDir=$stage",
            "/DOutputDir=$packagesFull", "/DOutputBaseFilename=$baseName", "/DLicenseFile=$license", "/DLanguagesFile=$languages",
            "/DGuideUrl=$(Get-KgGuideUrl -Version $Version)")
        if ($manifest.signed) {
            # $f is the quoted file name, $q a quote (Inno Setup's SignTool syntax).
            $pwsh = (Get-Command pwsh -CommandType Application | Select-Object -First 1).Source
            $sign = Join-Path $PSScriptRoot '..' 'sign.ps1' | Resolve-Path | Select-Object -ExpandProperty Path
            $arguments += @('/DSign=1', "/Skgsign=`$q$pwsh`$q -NoProfile -NonInteractive -File `$q$sign`$q -Require -Files `$f")
            Write-Host "Signing the $rid installer with setup/sign.ps1."
        }
        else {
            Write-Host "The $rid stage is not signed; the installer is not signed either."
        }
        Write-Host "=== Windows installer $rid"
        Invoke-KgNative -File $iscc -Arguments ($arguments + @($script))
        $output = Join-Path $packagesFull "$baseName.exe"
        if (-not (Test-Path -LiteralPath $output)) { throw "ISCC did not produce $output." }
        Write-Host "  $output"
    }
}
catch {
    Write-Host "WINDOWS INSTALLER FAILED: $($_.Exception.Message)"
    exit 1
}
exit 0
