#Requires -Version 7.3
<#
.SYNOPSIS
    Builds the self-contained XCOPY package of one runtime identifier from its stage directory.
.DESCRIPTION
    keysgateway-<version>-<rid>/ = the stage (with the user guide in docs/) + config/appsettings.example.json + run.cmd|run.sh + README.txt +
    build-manifest.json + empty data/ and logs/. Windows runtime identifiers give a .zip, Linux ones a .tar.gz (modes 0755/0644, owner root).
    Returns the path of the archive.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $Stage,
    [Parameter(Mandatory)][string] $Rid,
    [Parameter(Mandatory)][string] $Version,
    [Parameter(Mandatory)][string] $PackagesDir,
    [Parameter(Mandatory)][string] $WorkDir
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..' 'Common' 'KgBuild.psm1') -Force

$name = "keysgateway-$Version-$Rid"
$windows = Test-KgWindowsRid $Rid
$root = Join-Path $WorkDir $name
if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
New-Item -ItemType Directory -Path $root -Force | Out-Null
Copy-Item -Path (Join-Path $Stage '*') -Destination $root -Recurse -Force

$config = Join-Path $root 'config'
New-Item -ItemType Directory -Path $config | Out-Null
Move-Item -LiteralPath (Join-Path $root 'appsettings.example.json') -Destination (Join-Path $config 'appsettings.example.json')

if ($windows) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'run.cmd') -Destination $root
}
else {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'run.sh') -Destination $root
}
# README.txt names the online guide of this version; the guide itself (docs/) comes with the stage.
$readme = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot 'README.txt')).Replace('@GUIDE_URL@', (Get-KgGuideUrl -Version $Version))
[System.IO.File]::WriteAllText((Join-Path $root 'README.txt'), $readme, [System.Text.UTF8Encoding]::new($false))

# The manifest now describes the package; the .env form is for installers only.
# Empty data and logs folders: the configuration check requires the data directory to exist.
New-Item -ItemType Directory -Path (Join-Path $root 'data'), (Join-Path $root 'logs') | Out-Null
$stageManifest = Get-Content -LiteralPath (Join-Path $Stage 'build-manifest.json') -Raw | ConvertFrom-Json
# The release date is that of the stage: a stage from an older build without one is refused.
if ($null -eq $stageManifest.PSObject.Properties['releaseDate']) { throw "The stage manifest in '$Stage' has no release date; build the stage again." }
$releaseDate = if ($stageManifest.releaseDate -is [DateTime]) { $stageManifest.releaseDate.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { "$($stageManifest.releaseDate)" }
Write-KgManifest -Stage $root -Rid $Rid -Version $Version -ReleaseDate $releaseDate -Signed ([bool] $stageManifest.signed)
Remove-Item -LiteralPath (Join-Path $root 'build-manifest.env')
Assert-KgStage -Stage $root -Rid $Rid -Version $Version -Package

if ($windows) {
    $archive = Join-Path $PackagesDir "$name.zip"
    New-KgZip -Source $root -Destination $archive -RootName $name
}
else {
    $archive = Join-Path $PackagesDir "$name.tar.gz"
    New-KgTarGz -Source $root -Destination $archive -RootName $name -ExecutableNames @('KeysGateway.Server', 'run.sh', 'createdump')
}
Write-Host "Package: $archive"
return $archive
