# Build the Windows executable. Run from anywhere; output lands in C:\work.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$work = "C:\work\dolby-liberator-build"
New-Item -ItemType Directory -Force -Path $work | Out-Null
Write-Output "building in $work"
python -m PyInstaller --clean --noconfirm `
    --distpath "$work\dist" --workpath "$work\build" `
    "$root\build\dolby-liberator.spec"
$exe = "$work\dist\dolby-liberator.exe"
if (-not (Test-Path $exe)) { throw "no executable was produced" }
$size = [math]::Round((Get-Item $exe).Length / 1MB, 1)
Write-Output "built $exe ($size MB)"
& $exe where
