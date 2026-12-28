# build_gui.ps1 - builds dist\netblock.exe from netblock_gui.spec (netblock_gui.py)
# Run from project root. Creates dist\netblock.exe
# Uses venv-gui (created separately with pystray + pillow + pyinstaller; pass -CreateVenv to create it automatically).

param([switch]$Clean, [switch]$CreateVenv)
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
Set-Location $root

# Look for venv-gui in the project directory first, then in the user's home
$venvCandidates = @(
    (Join-Path $root "venv-gui"),
    (Join-Path $env:USERPROFILE "venv-gui")
)
$venvGui = $null
foreach ($c in $venvCandidates) {
    if (Test-Path (Join-Path $c "Scripts\pyinstaller.exe")) {
        $venvGui = $c
        break
    }
}
if (-not $venvGui -and $CreateVenv) {
    $venvGui = Join-Path $root "venv-gui"
    Write-Host "Creating $venvGui..." -ForegroundColor Cyan
    & py -3 -m venv $venvGui
    if ($LASTEXITCODE -ne 0) { Write-Error "Could not create venv-gui"; exit 1 }
    & (Join-Path $venvGui "Scripts\pip.exe") install --quiet pystray pillow pyinstaller
    if ($LASTEXITCODE -ne 0) { Write-Error "Could not install pystray/pillow/pyinstaller"; exit 1 }
}
if (-not $venvGui) {
    Write-Error "venv-gui not found. Create it automatically with:`n  .\build_gui.ps1 -CreateVenv`nOr manually:`n  py -3 -m venv venv-gui`n  .\venv-gui\Scripts\pip install pystray pillow pyinstaller"
    exit 1
}
Write-Host "Using venv-gui: $venvGui"
$pyi = Join-Path $venvGui "Scripts\pyinstaller.exe"

if ($Clean -and (Test-Path "$root\dist")) {
    Remove-Item "$root\dist" -Recurse -Force
}
if ($Clean -and (Test-Path "$root\build")) {
    Remove-Item "$root\build" -Recurse -Force
}

Write-Host "Building dist\netblock.exe from netblock_gui.spec..."
& $pyi --noconfirm "$root\netblock_gui.spec"

if ($LASTEXITCODE -eq 0) {
    Write-Host "Built: $root\dist\netblock.exe" -ForegroundColor Green
} else {
    Write-Error "Build failed (exit $LASTEXITCODE)"
    exit $LASTEXITCODE
}
