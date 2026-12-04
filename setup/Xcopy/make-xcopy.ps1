#Requires -Version 7
<#
.SYNOPSIS
    Builds the self-contained XCOPY package of one runtime identifier from its stage directory.
.DESCRIPTION
    keysgateway-<version>-<rid>/ = the stage + config/appsettings.example.json + run.cmd|run.sh + README.txt +
    build-manifest.json. Windows runtime identifiers give a .zip, Linux ones a .tar.gz (modes 0755/0644, owner root).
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
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'README.txt') -Destination $root

# The manifest now describes the package; the .env form is for installers only.
Write-KgManifest -Stage $root -Rid $Rid -Version $Version
Remove-Item -LiteralPath (Join-Path $root 'build-manifest.env')
Assert-KgStage -Stage $root -Rid $Rid -Version $Version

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
