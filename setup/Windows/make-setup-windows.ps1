#Requires -Version 7.3
<#
.SYNOPSIS
    Makes the Windows installers (Inno Setup): artifacts/packages/KeysGateway-<version>-<rid>-setup.exe.
.DESCRIPTION
    Called by setup/build.ps1 for -Packages windows. For each Windows runtime identifier the stage
    (<StageRoot>/<rid>) is compiled with KeysGateway.iss. The translations are generated from
    setup/Localization/SetupMessages*.arb, and the four license texts (LICENSE.md and the two commercial licenses), into
    <ArtifactsDir>/obj/windows-setup (nothing generated is committed).
    When the stage was signed (build-manifest.json "signed": true), Inno Setup signs setup.exe and the uninstaller with
    setup/sign.ps1 -Require; an unsigned stage gives an unsigned installer.
    The licence key checker of each architecture (KeysGateway.LicenseCheck.exe, published by build.ps1 with the same
    version and release date) is packed into the installer (not installed); a signed stage needs a signed checker.
.PARAMETER LicenseChecks
    Runtime identifier -> path of KeysGateway.LicenseCheck.exe for that architecture (build.ps1 passes its table).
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
    [Parameter(Mandatory)][System.Collections.IDictionary] $LicenseChecks,
    [string] $InnoSetupPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    Import-Module (Join-Path $PSScriptRoot '..' 'Common' 'KgBuild.psm1') -Force
    Import-Module (Join-Path $PSScriptRoot '..' 'Localization' 'SetupMessages.psm1') -Force
    $repo = Get-KgRepoRoot
    $iscc = Find-KgInnoCompiler -InnoSetupPath $InnoSetupPath
    Test-InnoLanguageFiles -InnoDirectory (Split-Path -Parent $iscc)

    $work = Join-Path ([System.IO.Path]::GetFullPath($ArtifactsDir)) 'obj' 'windows-setup'
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    $languages = Export-InnoMessages -OutDir (Join-Path $work 'localization')
    # The four license texts of the license page (the page shows the one the user chose; see KeysGateway.iss).
    $licenseDir = Join-Path $work 'licenses'
    [void] (Export-KgLicenseTexts -Destination $licenseDir -Windows)

    $script = Join-Path $PSScriptRoot 'KeysGateway.iss'
    $numeric = ($Version -split '-')[0]
    $packagesFull = [System.IO.Path]::GetFullPath($PackagesDir)
    New-Item -ItemType Directory -Path $packagesFull -Force | Out-Null
    foreach ($rid in $Rids) {
        if (-not (Test-KgWindowsRid $rid)) { throw "'$rid' is not a Windows runtime identifier." }
        $stage = [System.IO.Path]::GetFullPath((Join-Path $StageRoot $rid))
        Assert-KgStage -Stage $stage -Rid $rid -Version $Version
        $manifest = Get-Content -LiteralPath (Join-Path $stage 'build-manifest.json') -Raw | ConvertFrom-Json
        $licenseCheck = if ($LicenseChecks.Contains($rid)) { [string] $LicenseChecks[$rid] } else { '' }
        if (-not $licenseCheck -or -not (Test-Path -LiteralPath $licenseCheck -PathType Leaf)) { throw "No licence checker for $rid ('$licenseCheck')." }
        $licenseCheck = [System.IO.Path]::GetFullPath($licenseCheck)
        # The installer extracts it under this name (ExtractTemporaryFile in KeysGateway.iss).
        if ((Split-Path -Leaf $licenseCheck) -ne 'KeysGateway.LicenseCheck.exe') { throw "The licence checker of $rid must be named KeysGateway.LicenseCheck.exe: $licenseCheck" }
        if ($manifest.signed -and -not (Get-AuthenticodeSignature -LiteralPath $licenseCheck).SignerCertificate) {
            throw "The stage of $rid is signed, but its licence checker is not: $licenseCheck"
        }
        $innoArch = switch ($rid) { 'win-x64' { 'x64os' } 'win-arm64' { 'arm64' } default { throw "No Inno Setup architecture for '$rid'." } }
        $baseName = "KeysGateway-$Version-$rid-setup"
        $arguments = @(
            "/DAppVersion=$Version", "/DNumericVersion=$numeric", "/DInnoArch=$innoArch", "/DStageDir=$stage",
            "/DOutputDir=$packagesFull", "/DOutputBaseFilename=$baseName", "/DLicenseDir=$licenseDir", "/DLanguagesFile=$languages",
            "/DGuideUrl=$(Get-KgGuideUrl -Version $Version)", "/DRepositoryUrl=$(Get-KgRepositoryUrl)", "/DLicenseCheckExe=$licenseCheck")
        if ($manifest.signed) {
            # $f is the quoted file name, $q a quote (Inno Setup's SignTool syntax).
            # Inno Setup runs this pwsh while the signing token is present.
            $pwsh = Resolve-KgTool -Name 'pwsh' -Trusted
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
