# Draws the Grudge logo (a scowling eye) and saves grudge.png and grudge.ico next to this script.
param([string]$OutDir = $PSScriptRoot)
Add-Type -AssemblyName System.Drawing
$size = 256
$bmp = New-Object System.Drawing.Bitmap($size, $size)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = 'AntiAlias'
$g.Clear([System.Drawing.Color]::Transparent)

$bg = [System.Drawing.Color]::FromArgb(20, 22, 28)
$red = [System.Drawing.Color]::FromArgb(224, 27, 36)
$darkRed = [System.Drawing.Color]::FromArgb(110, 8, 14)

# rounded dark tile
$r = 44
$tile = New-Object System.Drawing.Drawing2D.GraphicsPath
$tile.AddArc(4, 4, $r, $r, 180, 90); $tile.AddArc($size - 4 - $r, 4, $r, $r, 270, 90)
$tile.AddArc($size - 4 - $r, $size - 4 - $r, $r, $r, 0, 90); $tile.AddArc(4, $size - 4 - $r, $r, $r, 90, 90); $tile.CloseFigure()
$g.FillPath((New-Object System.Drawing.SolidBrush $bg), $tile)
$g.DrawPath((New-Object System.Drawing.Pen $red, 5), $tile)

# the eye: an almond made of two curves
$eye = New-Object System.Drawing.Drawing2D.GraphicsPath
$eye.AddBezier(30, 138, 90, 52, 166, 52, 226, 138)
$eye.AddBezier(226, 138, 166, 214, 90, 214, 30, 138)
$eye.CloseFigure()
$g.FillPath((New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(240, 240, 240))), $eye)

# iris, slit pupil and glint, clipped to the eye
$g.SetClip($eye)
$irisRect = New-Object System.Drawing.Rectangle(78, 88, 100, 100)
$iris = New-Object System.Drawing.Drawing2D.LinearGradientBrush($irisRect, $red, $darkRed, 90)
$g.FillEllipse($iris, $irisRect)
$g.FillEllipse([System.Drawing.Brushes]::Black, 118, 92, 20, 92)
$g.FillEllipse([System.Drawing.Brushes]::White, 140, 104, 16, 16)
# the scowl: a slanted lid cutting off the top of the eye
$lid = New-Object System.Drawing.Drawing2D.GraphicsPath
$lid.AddPolygon(@((New-Object System.Drawing.Point(0, 0)), (New-Object System.Drawing.Point(256, 0)), (New-Object System.Drawing.Point(256, 128)), (New-Object System.Drawing.Point(0, 84))))
$g.SetClip($tile)
$g.FillPath((New-Object System.Drawing.SolidBrush $bg), $lid)
$g.ResetClip()
$g.DrawPath((New-Object System.Drawing.Pen $red, 5), $tile)

# brow line along the lid
$brow = New-Object System.Drawing.Pen($red, 12)
$brow.StartCap = 'Round'; $brow.EndCap = 'Round'
$g.DrawLine($brow, 34, 78, 222, 116)
$g.Dispose()

$png = Join-Path $OutDir 'grudge.png'
$bmp.Save($png, [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()

# .ico = a 6-byte header, one 16-byte directory entry, then the PNG bytes
$bytes = [System.IO.File]::ReadAllBytes($png)
$ms = New-Object System.IO.MemoryStream
$w = New-Object System.IO.BinaryWriter($ms)
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]1)
$w.Write([byte]0); $w.Write([byte]0); $w.Write([byte]0); $w.Write([byte]0)
$w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$bytes.Length); $w.Write([uint32]22)
$w.Write($bytes); $w.Flush()
[System.IO.File]::WriteAllBytes((Join-Path $OutDir 'grudge.ico'), $ms.ToArray())
"wrote $png and grudge.ico"
