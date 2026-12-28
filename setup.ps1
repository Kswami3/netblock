# One-time setup: create venv, install deps, download blocklists, write config.json
# $env:NETBLOCK_HOME (optional) keeps config.json / data\ / logs\ in another folder than the code.
#   .\setup.ps1                   normal first-time / repair run
#   .\setup.ps1 -RefreshDefaults  developers only: regenerate the tracked config.defaults.json from netblock.config.DEFAULTS
#                                 (tests/test_hardening.py fails when that file is out of date)
# Exit code 0 = set up (a failed block-list download is only a warning: DNS retries it at run time), 1 = a step failed (the message says which).
param([switch]$RefreshDefaults)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$venvPy = ".\.venv\Scripts\python.exe"
$minPython = "3.12"          # mitmproxy 12 (requirements.lock) needs Python >= 3.12

function Stop-Setup([string]$what) {
    Write-Host "`nSetup FAILED: $what" -ForegroundColor Red
    exit 1
}
# True when "<exe> <args>" exits 0 (stderr and a missing program are not errors here, just "no").
function Test-Native([string]$exe, [string[]]$arguments) {
    $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try { & $exe @arguments 2>$null | Out-Null; return ($LASTEXITCODE -eq 0) } catch { return $false } finally { $ErrorActionPreference = $old }
}
$verCheck = "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)"

function Find-Python312 {
    # Prefer the newest installed 3.12+ via `py` launcher, then direct PATH executables and common install paths.
    foreach ($v in "3.14", "3.13", "3.12", "3") {
        if (Test-Native "py" @("-$v", "-c", $verCheck)) { return @{ Exe = "py"; Args = @("-$v") } }
    }
    foreach ($exe in "python", "python3") {
        if (Test-Native $exe @("-c", $verCheck)) { return @{ Exe = $exe; Args = @() } }
    }
    foreach ($ver in "314", "313", "312") {
        foreach ($base in @("$env:LocalAppData\Programs\Python\Python$ver", "$env:ProgramFiles\Python$ver")) {
            $cand = Join-Path $base "python.exe"
            if ((Test-Path $cand) -and (Test-Native $cand @("-c", $verCheck))) { return @{ Exe = $cand; Args = @() } }
        }
    }
    return $null
}

if (-not (Test-Path .venv)) {
    $pick = Find-Python312
    if (-not $pick -and (Get-Command winget -ErrorAction SilentlyContinue)) {
        Write-Host "Python $minPython+ not found. Attempting automatic install of Python 3.12 via winget..." -ForegroundColor Cyan
        $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
        try {
            & winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements --silent
        } finally { $ErrorActionPreference = $old }
        $pick = Find-Python312
    }
    if (-not $pick) {
        Stop-Setup "Python $minPython or newer was not found. Install Python 3.12+ from https://www.python.org/downloads/ (tick 'Add python.exe to PATH' and 'py launcher') and run setup again."
    }
    & $pick.Exe @($pick.Args + @("-m", "venv", ".venv"))
    if ($LASTEXITCODE -ne 0) { Stop-Setup "could not create the .venv folder ($($pick.Exe) -m venv .venv exited with $LASTEXITCODE)" }
}
if (-not (Test-Path $venvPy)) { Stop-Setup "$venvPy is missing - delete the .venv folder and run setup again" }
if (-not (Test-Native $venvPy @("-c", $verCheck))) {
    Stop-Setup "the existing .venv uses a Python older than $minPython (netblock's dependencies need $minPython+). Delete the .venv folder and run setup again."
}

Write-Host "Installing dependencies..." -ForegroundColor Cyan
& $venvPy -m pip install --quiet -r requirements.lock      # the exact tested versions (requirements.txt is only the unpinned list)
if ($LASTEXITCODE -ne 0) { Stop-Setup "pip could not install requirements.lock (exit $LASTEXITCODE) - check the messages above and your internet connection" }

# Best-effort optional tray icon dependencies for the Windows Control Panel (non-fatal if offline).
if (-not (Test-Native $venvPy @("-c", "import pystray, PIL"))) {
    $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    try {
        & $venvPy -m pip install --quiet pystray Pillow 2>$null
        if ($LASTEXITCODE -ne 0) {
            Write-Host "Note: optional tray packages (pystray, Pillow) could not be installed. The Control Panel still works without a system tray icon." -ForegroundColor DarkGray
        }
    } finally { $ErrorActionPreference = $old }
}

# config.json holds ONLY your overrides (it is deep-merged over the built-in defaults, and a list you
# put there REPLACES the default list). Full reference of every option: config.defaults.json (tracked in the repository
# and kept in step with the code by tests/test_hardening.py, so it is NOT rewritten on every setup run).
$refDefaults = Join-Path $PSScriptRoot "config.defaults.json"
if ($RefreshDefaults -or -not (Test-Path $refDefaults)) {
    & $venvPy -c "import json, pathlib; from netblock.config import DEFAULTS; pathlib.Path('config.defaults.json').write_text(json.dumps(DEFAULTS, indent=2), encoding='utf-8')"
    if ($LASTEXITCODE -ne 0) { Stop-Setup "could not write config.defaults.json (exit $LASTEXITCODE)" }
}
$nbHome = ("$env:NETBLOCK_HOME").Trim()
$dataRoot = if ($nbHome) { $nbHome } else { "$PWD" }
if (-not (Test-Path $dataRoot)) { New-Item -ItemType Directory -Force $dataRoot | Out-Null }
if (-not (Test-Path (Join-Path $dataRoot "config.json"))) { [IO.File]::WriteAllText((Join-Path $dataRoot "config.json"), "{}") }
Write-Host "Downloading block lists..." -ForegroundColor Cyan
& $venvPy -m netblock.lists
# A failed download is NOT a failed setup: the DNS server downloads the lists itself when it starts and retries later, so
# everything else is installed and usable. `netblock.lists` exits non-zero when no source could be downloaded.
if ($LASTEXITCODE -ne 0) {
    Write-Host "`nWARNING: the block lists could not be downloaded (exit $LASTEXITCODE) - check your internet connection. Setup is otherwise complete; the DNS server retries the download when it runs (or run: .\netblock.ps1 update)." -ForegroundColor Yellow
}
Write-Host "`nSetup done. Next: double-click Launch-Netblock.cmd (or run .\netblock.ps1 start)   (see README.md for router / device setup; .\netblock.ps1 doctor checks this PC)" -ForegroundColor Green
exit 0          # explicit: a stale non-zero $LASTEXITCODE (the list download) must not leak out as the script's result
