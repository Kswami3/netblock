# One gate for local use and CI (Windows twin of scripts/check.sh): lint -> tests -> dependency audit.
# NETBLOCK_CI=1 requires Ruff and a completed dependency audit.
# For local work only, NETBLOCK_SKIP_AUDIT=1 skips the online step and outages produce a warning.
$ErrorActionPreference = "Stop"
$required = $env:NETBLOCK_CI -eq "1"
Set-Location (Join-Path $PSScriptRoot "..")
$py = if ($env:PYTHON) { $env:PYTHON } elseif (Test-Path ".venv\Scripts\python.exe") { ".venv\Scripts\python.exe" } else { "python" }
Write-Host "using: $py"

# The probe's exit code 1 ("module missing") must not leak into the step that asked: Step() judges $LASTEXITCODE.
function Test-Module($m) { & $py -c "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('$m') else 1)" 2>$null; $found = ($LASTEXITCODE -eq 0); $global:LASTEXITCODE = 0; return $found }
function Step($title, [scriptblock]$body) {
    Write-Host "==> $title"
    & $body
    if ($LASTEXITCODE -ne 0) { Write-Host "FAILED: $title" -ForegroundColor Red; exit 1 }
}

Step "lint (ruff: syntax errors / undefined names / bad f-strings)" {
    if (Test-Module "ruff") { & $py -m ruff check . }
    elseif ($required) { throw "CI requires ruff" }
    else { Write-Host "    ruff not installed - falling back to byte-compiling every module (pip install ruff for the real check)"; & $py -m compileall -q netblock tests }
}
Step "tests (offline)" { $env:NETBLOCK_ONLINE = "0"; & $py -m unittest discover -s tests }
Step "dependency audit (pip-audit on requirements.lock)" {
    $global:LASTEXITCODE = 0
    if ($env:NETBLOCK_SKIP_AUDIT -eq "1") {
        if ($required) { throw "NETBLOCK_SKIP_AUDIT is unavailable in CI" }
        Write-Host "    skipped: NETBLOCK_SKIP_AUDIT=1"
    }
    elseif (-not (Test-Module "pip_audit")) {
        if ($required) { throw "CI requires pip-audit" }
        Write-Host "    pip-audit not installed - skipped (pip install pip-audit)"
    }
    else {
        # Resolve transitive dependencies and fail on incomplete collection.
        $argList = @("-m", "pip_audit", "-r", "requirements.lock", "--strict")
        $outFile = [IO.Path]::GetTempFileName(); $errFile = [IO.Path]::GetTempFileName()
        try {
            $p = Start-Process -FilePath $py -ArgumentList $argList -NoNewWindow -Wait -PassThru -RedirectStandardOutput $outFile -RedirectStandardError $errFile
            $rc = $p.ExitCode
            $text = ((Get-Content $outFile -Raw), (Get-Content $errFile -Raw)) -join "`n"
        } finally { Remove-Item $outFile, $errFile -ErrorAction SilentlyContinue }
        Write-Host $text
        if ($rc -ne 0) {
            if ($text -match '(?im)known vulnerabilit|^Name +Version +ID') {
                Write-Host "pip-audit found vulnerable dependencies"; $global:LASTEXITCODE = 1
            } elseif (-not $required -and $text -match '(?i)ConnectionError|Connection aborted|Connection refused|Max retries exceeded|NewConnectionError|Name or service not known|getaddrinfo|Temporary failure in name resolution|timed out|ReadTimeout|ConnectTimeout|ProxyError|SSLError|Failed to resolve|Network is unreachable') {
                Write-Host "WARNING: the dependency audit could not reach its vulnerability service (offline?) - NOT checked this time." -ForegroundColor Yellow
            } else { Write-Host "pip-audit exited with code $rc"; $global:LASTEXITCODE = 1 }
        }
    }
}
Write-Host "OK - all checks passed."
