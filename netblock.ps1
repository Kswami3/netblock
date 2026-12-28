# netblock - one control script.      .\netblock.ps1            -> interactive menu
#   .\netblock.ps1 setup       first-time install: venv, packages, download lists
#   .\netblock.ps1 start       start DNS filter + proxy (the boot tasks if `install` was run, else hidden processes)
#   .\netblock.ps1 stop        stop both (boot tasks AND any processes started by this script)
#   .\netblock.ps1 restart
#   .\netblock.ps1 status      what is running (processes + boot tasks) + health check (exit code 0 = healthy)
#   .\netblock.ps1 open        open the dashboard in your browser
#   .\netblock.ps1 gui         open the desktop Control Panel
#   .\netblock.ps1 info        addresses to type into your router / devices
#   .\netblock.ps1 update      download the newest block lists now
#   .\netblock.ps1 logs        show the end of the DNS log
#   .\netblock.ps1 install     (Administrator) firewall rules + start at every boot + auto-restart
#   .\netblock.ps1 uninstall   (Administrator) remove boot tasks, the laptop guard and firewall rules
#   .\netblock.ps1 protect     (Administrator) make every program on THIS PC use netblock, not only the browser
#   .\netblock.ps1 unprotect   (Administrator) undo `protect`
#   .\netblock.ps1 doctor | unpin | events | devices | report | explain | allow | block | allow-temp | ai | config ...
#                              the same sub-commands as the `netblock` CLI (python -m netblock ...), e.g. `.\netblock.ps1 doctor`
#   .\netblock.ps1 run dns|proxy [args]   run one server in this window (like `netblock run ...`)
#   .\netblock.ps1 --version   print the version (also: version)
# Options: -NoProxy (DNS only)   -WhatIf (stop/uninstall: only print what would be done)
# NETBLOCK_HOME (environment variable): keep config.json, data\ and logs\ in that folder instead of next to the code.
param([Parameter(Position = 0)][string]$Command = "menu", [switch]$NoProxy, [switch]$WhatIf,
      [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest = @())
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$py = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
# Where config.json / data\ / logs\ live: $env:NETBLOCK_HOME when set (same rule as netblock.config), else this folder.
$nbHome = ("$env:NETBLOCK_HOME").Trim()
$dataRoot = if ($nbHome) { $nbHome } else { $PSScriptRoot }
$run = Join-Path $dataRoot "data\run"
$jobs = [ordered]@{ dns = "run_dns.ps1"; proxy = "run_proxy.ps1" }
$taskNames = @{ dns = "netblock-dns"; proxy = "netblock-proxy" }     # created by install_tasks.ps1
$cliCommands = @("doctor", "unpin", "events", "devices", "report", "explain", "allow", "block", "allow-temp", "ai", "config", "run")
$stopExit = 0
$updateExit = 0
$statusExit = 0          # exit code of `status`: the health check's (0 = healthy), 1 when not set up
$startExit = 0           # exit code of `start`: 1 when not set up, a boot task is disabled / could not be started, or a process did not start

function Test-Admin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function Need-Setup { if (-not (Test-Path $py)) { Write-Host "Not set up yet - run:  .\netblock.ps1 setup" -ForegroundColor Yellow; return $true }; $false }
function Get-Cfg { & $py -c "import json; from netblock.config import load_config; c=load_config(); print(json.dumps({'dns':c['dns']['port'],'dash':c['dashboard']['port'],'proxy':c['proxy']['listen_port'],'pac':c['pac']['port'],'host':c['dashboard']['host']}))" | ConvertFrom-Json }

# A PID file alone is not trusted: PIDs are reused (especially after a reboot), and `taskkill /F`
# on a recycled PID would kill an unrelated program. The process must be ours - its command line
# has to mention the wrapper script (run_dns.ps1 / run_proxy.ps1) - otherwise the file is stale.
function Test-OurProcess([int]$id, [string]$script) {
    try {
        $p = Get-CimInstance Win32_Process -Filter "ProcessId = $id" -ErrorAction Stop
        $file = [regex]::Escape((Join-Path $PSScriptRoot $script))
        return [bool]($p -and $p.Name -in "powershell.exe", "pwsh.exe" -and
            $p.CommandLine -match ('\s-File\s+"?' + $file + '"?\s*$'))
    } catch { return $false }
}

function Get-Pid($name) {
    $f = Join-Path $run "$name.pid"
    if (-not (Test-Path $f)) { return $null }
    $id = 0
    $line = Get-Content -LiteralPath $f -ErrorAction SilentlyContinue | Select-Object -First 1
    if ([int]::TryParse("$line", [ref]$id) -and $id -gt 0 -and (Get-Process -Id $id -ErrorAction SilentlyContinue)) {
        if (Test-OurProcess $id $jobs[$name]) { return $id }
        return $null   # inaccessible process or reused PID: never act on the number alone
    }
    if (-not $WhatIf) { Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue }
    return $null
}

# ---- the boot tasks made by `install` --------------------------------------------------------------
# After `install` the services belong to Task Scheduler (start at boot, restart on failure). Starting a second
# pair of processes next to them would just fail to bind port 53 and 8080 and loop, and `stop` would not touch the
# real ones - so every command below goes through the tasks whenever they exist.
function Get-NbTask($name) {
    try { return (Get-ScheduledTask -TaskName $taskNames[$name] -ErrorAction Stop) } catch { return $null }
}

function Wait-TaskStopped($name, [int]$seconds = 8) {
    for ($i = 0; $i -lt $seconds * 2; $i++) {
        $t = Get-NbTask $name
        if (-not $t -or $t.State -ne "Running") { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

# ---- orphaned servers ------------------------------------------------------------------------------
# A server (python / mitmdump) can outlive its powershell.exe wrapper - e.g. the wrapper was ended by something else
# while the child kept running. The task then shows "Ready", `stop` finds nothing to stop, and the orphan keeps the
# port and the single-instance lock: every new start exits with "another netblock DNS server is already running" while
# the orphan goes on serving only the addresses it had bound (a LAN address that came later stays unserved).
# Read only the serving PID recorded by THIS installation and data directory. The wrapper must
# be gone and the command line must independently identify the server. A matching substring in
# another Python program or another checkout is never enough to stop a process.
function Get-Strays($name) {
    $file = if ($name -eq "dns") { Join-Path $run "status.json" } else { Join-Path $run "proxy_stats.json" }
    if ($name -eq "dns" -and $env:NETBLOCK_STATUS_FILE) { $file = $env:NETBLOCK_STATUS_FILE }
    if ($name -eq "proxy" -and $env:NETBLOCK_STATS_FILE) { $file = $env:NETBLOCK_STATS_FILE }
    try {
        $state = Get-Content -LiteralPath $file -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if (-not $state.wrapper -or $state.wrapper.root -ne $PSScriptRoot) { return }
        $id = [int]$state.pid
        $wrapperId = [int]$state.wrapper.pid
        if ($id -le 0 -or $wrapperId -le 0) { return }
        if (Get-Process -Id $wrapperId -ErrorAction SilentlyContinue) { return }
        $p = Get-CimInstance Win32_Process -Filter "ProcessId = $id" -ErrorAction Stop
        if (-not $p -or -not $p.CommandLine -or -not $p.CreationDate) { return }
        $created = ([DateTimeOffset]$p.CreationDate).ToUnixTimeSeconds()
        if ($created -gt [long]$state.started -or [long]$state.started -gt [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) { return }
        if ($name -eq "dns") {
            $pattern = '^"?' + [regex]::Escape($py) + '"?\s+-m\s+netblock\.dns_server\s*$'
            if ($p.Name -eq "python.exe" -and $p.CommandLine -match $pattern) { return $p }
        } else {
            $addon = [regex]::Escape((Join-Path $PSScriptRoot "netblock\proxy_addon.py"))
            $conf = [regex]::Escape((Join-Path $dataRoot "data\mitm"))
            $pattern = '\s-s\s+"?' + $addon + '"?\s+--set\s+"?confdir=' + $conf + '"?\s'
            if ($p.Name -in "python.exe", "mitmdump.exe" -and $p.CommandLine -match $pattern -and
                $p.CommandLine -notmatch '\s--mode\b') { return $p }
        }
    } catch { return }   # no reliable proof, leave it alone
}

# A failed native command does not throw in Windows PowerShell 5.1.
function Stop-Tree([int]$id) {
    & taskkill /PID $id /T /F | Out-Null
    if ($LASTEXITCODE -ne 0 -and (Get-Process -Id $id -ErrorAction SilentlyContinue)) {
        throw "Could not stop process $id (exit $LASTEXITCODE). Check permissions before retrying."
    }
}

# Stops the orphans of one server. Returns how many were stopped (or would be, with -WhatIf).
function Remove-Strays($name) {
    $n = 0
    foreach ($s in (Get-Strays $name)) {
        if ((Get-NbTask $name).State -eq "Running" -or (Get-Pid $name)) { continue }
        # Do not use a PID recycled while checking the scheduler.
        $current = Get-Strays $name
        if (-not $current -or $current.ProcessId -ne $s.ProcessId -or $current.CreationDate -ne $s.CreationDate) { continue }
        $n++
        if ($WhatIf) { Write-Host "WhatIf: would stop the orphaned $name process (pid $($s.ProcessId))"; continue }
        Stop-Tree $s.ProcessId
        Write-Host "stopped an orphaned $name process (pid $($s.ProcessId)) that was still holding its port"
    }
    if ($n -eq 0 -and $name -eq "dns" -and -not (Test-Admin)) {
        # Not Administrator: a SYSTEM-owned orphan's command line is hidden, so it cannot be recognised. Port 53 held by a
        # python process while no boot task of ours is running is the same situation - say so instead of failing silently.
        try {
            $c = Get-Cfg
            $h = Get-NetUDPEndpoint -LocalPort $c.dns -ErrorAction Stop | Select-Object -First 1
            $owner = if ($h) { Get-Process -Id $h.OwningProcess -ErrorAction SilentlyContinue } else { $null }
            if ($owner -and $owner.ProcessName -like "python*") {
                Write-Host "WARNING: UDP $($c.dns) is held by python (pid $($owner.Id)) but no netblock task is running - probably an orphaned server. Run this from an Administrator PowerShell to stop it." -ForegroundColor Yellow
            }
        } catch { }
    }
    return $n
}

function Start-Netblock {
    $script:startExit = 0
    if (Need-Setup) { $script:startExit = 1; return }
    if (-not $WhatIf) { New-Item -ItemType Directory -Force $run | Out-Null }
    foreach ($n in $jobs.Keys) {
        if ($NoProxy -and $n -eq "proxy") { continue }
        $t = Get-NbTask $n
        $id = Get-Pid $n
        if ($id) { Write-Host "$n already running (pid $id)"; continue }
        if ($t) {
            if ($t.State -eq "Running") { Write-Host "$n already running (boot task $($taskNames[$n]))"; continue }
            if ($t.State -eq "Disabled") { Write-Host "$n boot task is DISABLED - enable it in Task Scheduler (or run: .\netblock.ps1 uninstall)" -ForegroundColor Yellow; $script:startExit = 1; continue }
            if ((Remove-Strays $n) -gt 0 -and -not $WhatIf) { Start-Sleep 2 }     # an orphan would make the new server exit at once
            if ($WhatIf) { Write-Host "WhatIf: would start the $n boot task"; continue }
            try { Start-ScheduledTask -TaskName $taskNames[$n]; Write-Host "started $n (boot task $($taskNames[$n]))" }
            catch { Write-Host "could not start the $n boot task: $($_.Exception.Message)  (tasks made with -RunAsSystem need an Administrator PowerShell)" -ForegroundColor Yellow; $script:startExit = 1 }
            continue
        }
        if ((Remove-Strays $n) -gt 0 -and -not $WhatIf) { Start-Sleep 2 }
        if ($WhatIf) { Write-Host "WhatIf: would start $n"; continue }
        try {
            $p = Start-Process powershell -WindowStyle Hidden -PassThru -ArgumentList "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSScriptRoot\$($jobs[$n])`"" `
                -RedirectStandardOutput "$run\$n.out.log" -RedirectStandardError "$run\$n.err.log"
        } catch { Write-Host "could not start ${n}: $($_.Exception.Message)" -ForegroundColor Yellow; $script:startExit = 1; continue }
        Set-Content "$run\$n.pid" $p.Id
        Write-Host "started $n (pid $($p.Id))"
    }
    $c = Get-Cfg
    Write-Host "Dashboard: http://localhost:$($c.dash)   (the server answers at once; the big block lists finish loading within ~10-60 s)"
}

function Stop-Netblock {
    $script:stopExit = 0
    foreach ($n in $jobs.Keys) {
        if ($NoProxy -and $n -eq "proxy") { continue }
        $t = Get-NbTask $n
        if ($t -and $t.State -eq "Running") {
            if ($WhatIf) { Write-Host "WhatIf: would stop the $n boot task ($($taskNames[$n])) and the processes it started" }
            else {
                try {
                    Stop-ScheduledTask -TaskName $taskNames[$n]
                    if (Wait-TaskStopped $n) { Write-Host "stopped $n (boot task; it starts again at the next boot - see: .\netblock.ps1 uninstall)" }
                    else { $script:stopExit = 1; Write-Host "asked the $n boot task to stop but it is still running - check Task Scheduler" -ForegroundColor Yellow }
                } catch { $script:stopExit = 1; Write-Host "could not stop the $n boot task: $($_.Exception.Message)  (tasks made with -RunAsSystem need an Administrator PowerShell)" -ForegroundColor Yellow }
            }
        }
        $id = Get-Pid $n          # only returns a PID that is verified to be our wrapper process
        if ($id) {
            if ($WhatIf) { Write-Host "WhatIf: would stop $n (pid $id) and its child processes" }
            else {
                if ((Get-Pid $n) -ne $id) { throw "The $n wrapper changed while stopping. Check status." }
                Stop-Tree $id
                Remove-Item -LiteralPath (Join-Path $run "$n.pid") -ErrorAction SilentlyContinue
                Write-Host "stopped $n"
            }
        } elseif (-not ($t -and $t.State -eq "Running")) { Write-Host "$n not running" }
        # Whatever is left of this server now is an orphan - unless its boot task refused to stop (then it is the real one).
        $left = Get-NbTask $n
        if (-not ($left -and $left.State -eq "Running")) {
            # A stopped task can report Ready before its wrapper has actually exited.
            if (-not $WhatIf -and ($id -or ($t -and $t.State -eq "Running"))) {
                Start-Sleep -Milliseconds 500
            }
            [void](Remove-Strays $n)
        }
    }
}

function Show-Status {
    $script:statusExit = 1
    if (Need-Setup) { return }
    foreach ($n in $jobs.Keys) {
        $id = Get-Pid $n
        $t = Get-NbTask $n
        $state = if ($id) { "running (pid $id)" } else { "not started by this script" }
        $boot = ""
        if ($t) {
            $info = $null
            try { $info = Get-ScheduledTaskInfo -TaskName $taskNames[$n] -ErrorAction Stop } catch { }
            $res = if ($info) { "  last result 0x{0:X}" -f [uint32]$info.LastTaskResult } else { "" }
            $boot = "  [boot task: $($t.State)$res]"
            if ($t.State -eq "Running" -and -not $id) { $state = "running (boot task)" }
        }
        Write-Host ("{0,-6} {1}{2}" -f $n, $state, $boot)
    }
    & $py -m netblock.healthcheck
    $script:statusExit = $LASTEXITCODE
}

function Show-Info {
    if (Need-Setup) { return }
    & $py -m netblock info
}

function Open-Dashboard {
    $c = Get-Cfg
    $h = if ($c.host -and $c.host -notin "0.0.0.0", "::") { $c.host } else { "localhost" }
    Start-Process "http://${h}:$($c.dash)"
}

function Open-Gui {
    $exe = Join-Path $PSScriptRoot "dist\netblock.exe"
    $pyw = Join-Path $PSScriptRoot ".venv\Scripts\pythonw.exe"
    $gui = Join-Path $PSScriptRoot "netblock_gui.py"
    if (Test-Path $exe) { Start-Process $exe; return }
    if (Test-Path $pyw) { Start-Process $pyw -ArgumentList "`"$gui`""; return }
    if (Test-Path $py)  { Start-Process $py  -ArgumentList "`"$gui`""; return }
    Write-Host "Not set up yet - run:  .\netblock.ps1 setup   (or double-click Launch-Netblock.cmd)" -ForegroundColor Yellow
}

function Update-Lists {
    $script:updateExit = 1
    if (Need-Setup) { return }
    & $py -m netblock update
    $script:updateExit = $LASTEXITCODE
}

function Install-All {
    if ($WhatIf) { Write-Host "WhatIf: would install firewall rules and boot tasks"; return }
    if (-not (Test-Admin)) { Write-Host "Please run this from an *Administrator* PowerShell." -ForegroundColor Yellow; return }
    & "$PSScriptRoot\setup_firewall.ps1"
    Stop-Netblock                                   # the scheduled tasks take over from here
    if ($stopExit) { throw "Services could not be stopped. Boot tasks left unchanged." }
    if ($NoProxy) { & "$PSScriptRoot\install_tasks.ps1" -NoProxy } else { & "$PSScriptRoot\install_tasks.ps1" }
}

function Uninstall-All {
    if (-not (Test-Admin)) { Write-Host "Please run this from an *Administrator* PowerShell." -ForegroundColor Yellow; return }
    if ($WhatIf) { Write-Host "WhatIf: would remove scheduled tasks netblock-dns / netblock-proxy and firewall rules 'netblock*'"; return }
    & "$PSScriptRoot\install_tasks.ps1" -Remove
    Get-NetFirewallRule -DisplayName "netblock*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Write-Host "removed boot tasks and firewall rules"
}

function Show-Menu {
    while ($true) {
        Write-Host ""
        Write-Host "  netblock" -ForegroundColor Cyan
        Write-Host "   1  Start            5  Show addresses for router / devices"
        Write-Host "   2  Stop             6  Update block lists now"
        Write-Host "   3  Status + health  7  Install: firewall + start at boot (Admin)"
        Write-Host "   4  Open dashboard   8  Uninstall boot tasks (Admin)"
        Write-Host "   9  First-time setup D  Doctor (what is wrong on this PC?)   G  Control Panel (GUI)   0  Quit"
        switch ((Read-Host "Choose").ToLower()) {
            "1" { Start-Netblock } "2" { Stop-Netblock } "3" { Show-Status } "4" { Open-Dashboard }
            "5" { Show-Info } "6" { Update-Lists } "7" { Install-All } "8" { Uninstall-All }
            "9" { & "$PSScriptRoot\setup.ps1" } "d" { if (-not (Need-Setup)) { & $py -m netblock doctor } } "g" { Open-Gui } "0" { return } default { }
        }
    }
}

# `.\netblock.ps1 --version`: typed in a console the word arrives as $Command, but through `powershell -File` PowerShell
# swallows it into $Rest and $Command stays "menu" - accept both.
if ($Command -in "--version", "version" -or ($Command -eq "menu" -and ($Rest -contains "--version" -or $Rest -contains "-version"))) {
    if (Need-Setup) { exit 1 }
    & $py -m netblock --version
    exit $LASTEXITCODE
}
if ($cliCommands -contains $Command.ToLower()) {      # the python CLI does the work; keep its exit code
    if (Need-Setup) { exit 1 }
    & $py -m netblock $Command.ToLower() @Rest
    exit $LASTEXITCODE
}

switch ($Command.ToLower()) {
    "setup"     { & "$PSScriptRoot\setup.ps1"; $setupExit = $LASTEXITCODE; if (Test-Path $py) { Show-Info }; exit $setupExit }
    "start"     { Start-Netblock; exit $startExit }
    "stop"      { Stop-Netblock; exit $stopExit }
    "restart"   {
        Stop-Netblock
        if ($stopExit) { exit $stopExit }
        if ($WhatIf) { Write-Host "WhatIf: would start the selected services again"; exit 0 }
        Start-Sleep 2; Start-Netblock; exit $startExit
    }
    "status"    { Show-Status; exit $statusExit }
    "open"      { Open-Dashboard }
    "gui"       { Open-Gui }
    "info"      { Show-Info }
    "update"    { Update-Lists; exit $updateExit }
    "logs"      { Get-Content (Join-Path $dataRoot "logs\dns.log") -Tail 40 }
    "install"   { Install-All }
    "uninstall" { Uninstall-All }
    "protect"   { & "$PSScriptRoot\install_guard.ps1" -WhatIf:$WhatIf; exit $LASTEXITCODE }
    "unprotect" { & "$PSScriptRoot\install_guard.ps1" -Remove -WhatIf:$WhatIf; exit $LASTEXITCODE }
    "menu"      { Show-Menu }
    default     { Get-Content $PSCommandPath -TotalCount 22 | Where-Object { $_ -match '^#' } | ForEach-Object { $_ -replace '^# ?', '' } }
}
