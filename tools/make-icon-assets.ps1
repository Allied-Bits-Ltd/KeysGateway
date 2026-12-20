#Requires -Version 7.3
<#
.SYNOPSIS
    Makes the derived icon files from the logo PNGs in assets/: assets/keysgateway.ico and the installer wizard images
    in setup/Windows/images.
.DESCRIPTION
    The logo itself (assets/keysgateway-<size>.png and keysgateway.svg) comes from the artwork and is not generated. This
    script is only for rebuilding what is derived from it; the results are committed, so a normal build does not run it.
      assets/keysgateway.ico           PNG-compressed icon with 16, 20, 24, 32, 48, 128 and 256 pixel images (256 scaled
                                       down from the 512 pixel logo). Used as the icon of KeysGateway.Server.exe and of the
                                       Windows installer and uninstaller.
      setup/Windows/images/small-*.bmp the small wizard image (top right of the inner pages) at several DPI scales.
      setup/Windows/images/large-*.bmp the large wizard image (Welcome and Finished pages): the logo on the background
                                       gradient of the logo, which is why the two blend into one picture.
    Windows only (System.Drawing).
#>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$repo = Resolve-Path (Join-Path $PSScriptRoot '..')
$assets = Join-Path $repo 'assets'
$images = Join-Path $repo 'setup' 'Windows' 'images'
New-Item -ItemType Directory -Path $images -Force | Out-Null
$logo = [System.Drawing.Image]::FromFile((Join-Path $assets 'keysgateway-512.png'))

function Resize-KgLogo([int] $Width, [int] $Height) {
    $bitmap = [System.Drawing.Bitmap]::new($Width, $Height, [System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $g = [System.Drawing.Graphics]::FromImage($bitmap)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    return @{ Bitmap = $bitmap; Graphics = $g }
}

# --- the icon
$sizes = 16, 20, 24, 32, 48, 128, 256
$entries = foreach ($size in $sizes) {
    if ($size -eq 256) {
        $canvas = Resize-KgLogo 256 256
        $canvas.Graphics.DrawImage($logo, 0, 0, 256, 256)
        $canvas.Graphics.Dispose()
        $stream = [System.IO.MemoryStream]::new()
        $canvas.Bitmap.Save($stream, [System.Drawing.Imaging.ImageFormat]::Png)
        $canvas.Bitmap.Dispose()
        [pscustomobject]@{ Size = 256; Data = $stream.ToArray() }
    }
    else {
        [pscustomobject]@{ Size = $size; Data = [System.IO.File]::ReadAllBytes((Join-Path $assets "keysgateway-$size.png")) }
    }
}
$stream = [System.IO.MemoryStream]::new()
$writer = [System.IO.BinaryWriter]::new($stream)
$writer.Write([uint16] 0); $writer.Write([uint16] 1); $writer.Write([uint16] $entries.Count)
$offset = 6 + 16 * $entries.Count
foreach ($entry in $entries) {
    $dimension = if ($entry.Size -ge 256) { 0 } else { $entry.Size }
    $writer.Write([byte] $dimension); $writer.Write([byte] $dimension); $writer.Write([byte] 0); $writer.Write([byte] 0)
    $writer.Write([uint16] 1); $writer.Write([uint16] 32); $writer.Write([uint32] $entry.Data.Length); $writer.Write([uint32] $offset)
    $offset += $entry.Data.Length
}
foreach ($entry in $entries) { $writer.Write($entry.Data) }
$writer.Flush()
[System.IO.File]::WriteAllBytes((Join-Path $assets 'keysgateway.ico'), $stream.ToArray())
Write-Host "assets/keysgateway.ico: $($entries.Count) images, $($stream.Length) bytes"

# --- the small wizard image: 55x55 at 100 %, then the sizes Inno Setup picks at higher DPI scales
foreach ($size in 55, 69, 83, 97, 110, 138) {
    $canvas = Resize-KgLogo $size $size
    $canvas.Graphics.DrawImage($logo, 0, 0, $size, $size)
    $canvas.Graphics.Dispose()
    $canvas.Bitmap.Save((Join-Path $images "small-$size.bmp"), [System.Drawing.Imaging.ImageFormat]::Bmp)
    $canvas.Bitmap.Dispose()
}

# --- the large wizard image: 164x314 at 100 %. The logo's background is a horizontal gradient (#065861 on the left to
# #269597 on the right), so a picture as wide as the logo, with the logo in it at full width and the same gradient
# behind it, shows no seam.
foreach ($scale in @(@(164, 314), @(205, 392), @(246, 471), @(328, 628))) {
    $width = $scale[0]; $height = $scale[1]
    $canvas = Resize-KgLogo $width $height
    $g = $canvas.Graphics
    $rect = [System.Drawing.Rectangle]::new(0, 0, $width, $height)
    $brush = [System.Drawing.Drawing2D.LinearGradientBrush]::new($rect, [System.Drawing.ColorTranslator]::FromHtml('#065861'),
        [System.Drawing.ColorTranslator]::FromHtml('#269597'), [System.Drawing.Drawing2D.LinearGradientMode]::Horizontal)
    $g.FillRectangle($brush, $rect)
    $brush.Dispose()
    $g.DrawImage($logo, 0, [int](($height - $width) / 2 - $height * 0.08), $width, $width)
    $g.Dispose()
    $canvas.Bitmap.Save((Join-Path $images "large-$width.bmp"), [System.Drawing.Imaging.ImageFormat]::Bmp)
    $canvas.Bitmap.Dispose()
}
$logo.Dispose()
Write-Host 'setup/Windows/images: wizard images written.'
