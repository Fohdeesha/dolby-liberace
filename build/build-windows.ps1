# Build the Windows executable. Run from anywhere; output lands in C:\work.
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$work = "C:\work\dolby-liberator-build"
New-Item -ItemType Directory -Force -Path $work | Out-Null
Write-Output "building in $work"
# PyInstaller and paramiko live in a venv beside the build, not in the system
# python - which is why running this with the wrong one says "No module named
# PyInstaller" rather than anything useful.
$py = "$work\venv\Scripts\python.exe"
if (-not (Test-Path $py)) {
    $py = "python"
    Write-Output "no venv at $work\venv; using $py"
}
& $py -m PyInstaller --clean --noconfirm `
    --distpath "$work\dist" --workpath "$work\build" `
    "$root\build\dolby-liberator.spec"
$exe = "$work\dist\dolby-liberator.exe"
if (-not (Test-Path $exe)) { throw "no executable was produced" }
$size = [math]::Round((Get-Item $exe).Length / 1MB, 1)
Write-Output "built $exe ($size MB)"
& $exe where
