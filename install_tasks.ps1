# Run from an *Administrator* PowerShell. Starts the DNS filter and the proxy automatically at boot
# (hidden, no logon needed) and restarts them if they crash.
#   .\install_tasks.ps1                  install / update  (least-privilege: runs as YOU, not as SYSTEM)
#   .\install_tasks.ps1 -WhatIf          only print what would be changed - nothing is touched
#   .\install_tasks.ps1 -Remove          uninstall (also undoes the folder lock and the sleep setting, see below)
#   .\install_tasks.ps1 -Remove -KeepAcl uninstall but leave the folder permissions as they are
#   .\install_tasks.ps1 -RunAsSystem     legacy mode: run as SYSTEM (see the warning below)
#   .\install_tasks.ps1 -NoProxy         DNS filter only
#   .\install_tasks.ps1 -SkipAcl         do not touch folder permissions (not recommended)
#   .\install_tasks.ps1 -ConfigWritable  let the runtime user EDIT config.json (default: read-only for it, see below)
#   .\install_tasks.ps1 -PreventSleep    ALSO stop this PC from sleeping / hibernating while on AC power (opt-in)
#   .\install_tasks.ps1 -RestoreSleep    put the sleep / hibernate timeouts back as they were before -PreventSleep
#
# WHY NOT SYSTEM (security trade-off)
#   The scripts and Python files in this folder are executed by the task. If the task runs as SYSTEM
#   and any ordinary user can modify those files (the default for new folders created under C:\), that
#   user can plant code that runs as SYSTEM at the next boot = local privilege escalation. The DNS server
#   also parses untrusted network input all day, so a bug in it should not be a SYSTEM bug.
#   Port 53 does NOT require SYSTEM on Windows, so the default here is:
#     * the task runs as the installing user with LogonType S4U ("run whether the user is logged on or not",
#       no password stored) and RunLevel Limited (a standard, non-elevated token even for admins);
#     * the project folder is locked so only SYSTEM / Administrators can change code; the runtime
#       folders (data, logs) stay writable by that user, and data\mitm (the CA private key) stays private.
#   Known limits of S4U: no access to network shares / EFS-encrypted files, and the user's profile hive
#   (HKCU) is not loaded. The account also needs the "Log on as a batch job" right (members of
#   Administrators have it by default) - REBOOT-TEST the tasks after installing; if a task does not start
#   (check "Task Scheduler > netblock-dns > Last Run Result", or `netblock status`) use -RunAsSystem and
#   keep the folder ACL lock (it is what makes SYSTEM mode safe).
#
# WHAT THE LOCK LEAVES WRITABLE / READABLE (and the trade-off)
#   Code (the folder itself, netblock\, scripts, .venv): SYSTEM + Administrators write; ordinary users may read/run.
#   Everything the running service writes lives under data\ and logs\ - including the files you and the dashboard
#   edit (data\user\allowlist.txt, custom_blocklist.txt, rewrites.txt, custom_filters.txt). The runtime user gets
#   Modify on data\ and logs\ ONLY and NOTHING in the project root itself: it cannot create files next to the code
#   (no planted json.py) and a bug in the running server cannot rewrite its own code.
#   data\ and logs\ are PRIVATE: inheritance is cut, so only SYSTEM, Administrators and the runtime user can even
#   read them (settings.json, devices.json with MAC addresses and hostnames, events.jsonl, reports, the query
#   history, .env / dashboard token, and data\mitm = the CA private key). Other local accounts cannot.
#   config.json (and .env, if you use one) are hand-edited and never written by the program, so the runtime user gets
#   READ only - a compromised service cannot rewrite its own configuration (e.g. open the dashboard to the LAN or
#   change the upstream DNS). Edit them from an elevated editor, or install with -ConfigWritable to trade that
#   protection for convenience. .git (and .pytest_cache / .ruff_cache) are not part of the lock: they stay writable.
#   Every icacls call is checked; on any failure the folder is rolled back and NO task is registered, so you never
#   end up half-locked. The lock is recorded in <data>\run\acl-lock.json so that -Remove can undo it.
#   No Python is run elevated by this script: the legacy-file move below is plain PowerShell, because the venv's
#   interpreter (pyvenv.cfg 'home') usually lives in a user-writable folder.
#
# NETBLOCK_HOME: when the environment variable is set, config.json / data\ / logs\ live in that folder instead of next
# to the code; the tasks are registered with the same value so the service finds them.
[CmdletBinding(SupportsShouldProcess)]
param([switch]$Remove, [switch]$NoProxy, [switch]$RunAsSystem, [switch]$SkipAcl, [switch]$KeepAcl,
      [switch]$ConfigWritable, [switch]$PreventSleep, [switch]$RestoreSleep)
$ErrorActionPreference = "Stop"
$names = @("netblock-dns", "netblock-proxy")
$root = $PSScriptRoot
$nbHome = ("$env:NETBLOCK_HOME").Trim()
$dataRoot = if ($nbHome) { $nbHome } else { $root }                          # where config.json / data / logs live
$aclMarker = Join-Path $dataRoot "data\run\acl-lock.json"
$powerMarker = Join-Path $dataRoot "data\run\power-prev.json"
$userFiles = @("allowlist.txt", "custom_blocklist.txt", "rewrites.txt", "custom_filters.txt")   # dashboard / user edited
$devDirs = @(".git", ".pytest_cache", ".ruff_cache")                                            # never locked
$meSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value                           # the installing user

# ---- helpers ------------------------------------------------------------------------------------
# Native commands do not throw under $ErrorActionPreference = "Stop": check the exit code ourselves.
function Invoke-Icacls([string]$What, [string[]]$IcaclsArgs) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"       # PS 5.1 turns native stderr into terminating errors under "Stop"
    try { $out = & icacls @IcaclsArgs 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $old }
    if ($LASTEXITCODE -ne 0) { throw "icacls failed (exit $LASTEXITCODE) while trying to: $What`n$($out -join "`n")" }
}

# Is this path writable by anybody other than SYSTEM / Administrators / TrustedInstaller?
function Get-WriterIdentities([string]$path) {
    $bad = @()
    try {
        foreach ($ace in (Get-Acl -LiteralPath $path).Access) {
            if ($ace.AccessControlType -ne "Allow") { continue }
            if (-not ($ace.FileSystemRights -band ([System.Security.AccessControl.FileSystemRights]"WriteData, AppendData, Modify, FullControl, Delete, WriteAttributes"))) { continue }
            $id = $ace.IdentityReference.Value
            if ($id -match '^(NT AUTHORITY\\SYSTEM|BUILTIN\\Administrators|NT SERVICE\\TrustedInstaller|CREATOR OWNER)$') { continue }
            $bad += $id
        }
    } catch { }
    return ($bad | Select-Object -Unique)
}

# `powercfg /query` prints words in the user's language, so only the numbers are used: the last two 0x........
# values of a setting are its CURRENT AC and DC values, in seconds. Returns @(ac, dc) or $null. Pure function.
function ConvertFrom-PowerCfg([string]$text) {
    $m = [regex]::Matches($text, '0x([0-9a-fA-F]{8})')
    if ($m.Count -lt 2) { return $null }
    return @([Convert]::ToInt64($m[$m.Count - 2].Groups[1].Value, 16), [Convert]::ToInt64($m[$m.Count - 1].Groups[1].Value, 16))
}

function Get-PowerSeconds([string]$setting) {
    $txt = (& powercfg /query SCHEME_CURRENT SUB_SLEEP $setting 2>$null) -join "`n"
    return (ConvertFrom-PowerCfg $txt)
}

# Plain-PowerShell version of netblock.config.migrate_user_files(): move allowlist.txt & co. from next to the code
# into <data>\user\ and create the four files when missing. Never overwrites a file that has content, never deletes
# anything when both copies have different content.
function Move-LegacyUserFiles([string]$fromDir, [string]$toDir) {
    $moved = @()
    foreach ($f in $userFiles) {
        $old = Join-Path $fromDir $f
        $new = Join-Path $toDir $f
        if (Test-Path $old) {
            $oldLen = (Get-Item $old).Length
            if (-not (Test-Path $new)) { Move-Item -LiteralPath $old -Destination $new; $moved += $f }
            elseif ((Get-Item $new).Length -eq 0 -and $oldLen -gt 0) { Move-Item -LiteralPath $old -Destination $new -Force; $moved += $f }
            elseif ($oldLen -gt 0) { Write-Warning "$old differs from $new and was left in place - merge them by hand" }
        }
        if (-not (Test-Path $new)) { New-Item -ItemType File -Path $new | Out-Null }
    }
    return $moved
}

function Restore-SleepSettings {
    if (-not (Test-Path $powerMarker)) { Write-Host "sleep settings: nothing recorded by -PreventSleep, nothing to restore"; return }
    try { $prev = Get-Content $powerMarker -Raw | ConvertFrom-Json } catch { Write-Warning "could not read $powerMarker"; return }
    foreach ($p in @(@("standby", "standby-timeout-ac"), @("hibernate", "hibernate-timeout-ac"))) {
        $secs = $prev.($p[0])
        if ($null -eq $secs) { continue }
        $min = [int][math]::Round([double]$secs / 60)
        if ($PSCmdlet.ShouldProcess("powercfg", "/change $($p[1]) $min   (restore the AC $($p[0]) timeout)")) {
            & powercfg /change $p[1] $min | Out-Null
            Write-Host "restored: AC $($p[0]) timeout = $min min (0 = never)"
        }
    }
    if (-not $WhatIfPreference) { Remove-Item $powerMarker -ErrorAction SilentlyContinue }
}

# ---- uninstall ----------------------------------------------------------------------------------
if ($RestoreSleep -and -not $Remove) { Restore-SleepSettings; return }

if ($Remove) {
    foreach ($n in $names) {
        if ($PSCmdlet.ShouldProcess($n, "Unregister scheduled task")) {
            Unregister-ScheduledTask -TaskName $n -Confirm:$false -ErrorAction SilentlyContinue
        }
    }
    # The laptop guard points Windows at netblock: without netblock it has nothing to do here.
    & "$PSScriptRoot\install_guard.ps1" -Remove -WhatIf:$WhatIfPreference
    Write-Host "removed scheduled tasks"
    if (Test-Path $powerMarker) { Restore-SleepSettings }
    if ((Test-Path $aclMarker) -and -not $KeepAcl) {
        if ($PSCmdlet.ShouldProcess($root, "Undo the folder lock (restore inherited permissions, drop the explicit grants made by the installer)")) {
            try {
                $sid = $meSid
                try { $m = Get-Content $aclMarker -Raw | ConvertFrom-Json; if ($m.sid) { $sid = $m.sid } } catch { }
                # /reset on the root: back to the permissions inherited from the parent folder (Windows propagates
                # that to the files below). Deliberately NOT recursive: data\mitm keeps its private ACL (CA key).
                Invoke-Icacls "restore inherited permissions on the project folder" @($root, "/reset")
                # data\, logs\, config.json and .env had their inheritance cut for privacy: turn it back on.
                foreach ($p in @((Join-Path $dataRoot "data"), (Join-Path $dataRoot "logs"), (Join-Path $dataRoot "config.json"), (Join-Path $dataRoot ".env"))) {
                    if (Test-Path $p) { try { Invoke-Icacls "restore inherited permissions on $p" @($p, "/reset") } catch { Write-Warning "$($_.Exception.Message)" } }
                }
                foreach ($t in (@("data", "logs", "config.json") + $userFiles + $devDirs)) {
                    $p = Join-Path $root $t
                    if (Test-Path $p) { try { Invoke-Icacls "drop explicit grant on $t" @($p, "/remove:g", "*$sid") } catch { } }
                }
                Remove-Item $aclMarker -ErrorAction SilentlyContinue
                Write-Host "restored folder permissions (the installer's lock is undone; data\mitm is still private)"
            } catch {
                Write-Warning "Could not restore the folder permissions: $($_.Exception.Message)`nRun this from an elevated PowerShell, or fix them by hand:  icacls `"$root`" /reset"
            }
        }
    } elseif (Test-Path $aclMarker) {
        Write-Host "left the folder permissions as they are (-KeepAcl); undo later with:  icacls `"$root`" /reset"
    }
    return
}

$me = "$env:USERDOMAIN\$env:USERNAME"

# ---- 0. pre-flight warnings --------------------------------------------------------------------
$pyHome = $null
$cfgFile = Join-Path $root ".venv\pyvenv.cfg"
if (Test-Path $cfgFile) {
    $line = Get-Content $cfgFile | Where-Object { $_ -match '^\s*home\s*=' } | Select-Object -First 1
    if ($line) { $pyHome = ($line -split '=', 2)[1].Trim() }
}
if ($pyHome -and (Test-Path $pyHome)) {
    $w = Get-WriterIdentities $pyHome
    if ($w) {
        $msg = "The Python interpreter used by the venv ($pyHome) is writable by: $($w -join ', ')."
        if ($RunAsSystem) {
            Write-Warning "$msg Running as SYSTEM from it allows privilege escalation. Install Python for all users (C:\Program Files\Python3xx) and re-create .venv, or drop -RunAsSystem."
        } else {
            Write-Host "note: $msg Fine while the task runs as you (no privilege gained); it matters only with -RunAsSystem." -ForegroundColor Yellow
        }
    }
}
if ($RunAsSystem) { Write-Warning "-RunAsSystem: code in $root will run as SYSTEM. Keep the folder ACL lock enabled (do not use -SkipAcl)." }

# ---- 1. folder permissions ---------------------------------------------------------------------
foreach ($d in @("data", "data\run", "data\mitm", "data\user", "logs")) {
    if ($PSCmdlet.ShouldProcess("$dataRoot\$d", "Create folder")) { New-Item -ItemType Directory -Force "$dataRoot\$d" | Out-Null }
}
$runUser = if ($RunAsSystem) { $null } else { $me }
if (-not $SkipAcl) {
    $lockStarted = $false
    try {
        # 0b. Move allowlist.txt & co. from next to the code into data\user\ (older versions kept them in the root).
        #     Plain PowerShell, done BEFORE the lock because afterwards the runtime user may not touch the root, and
        #     WITHOUT running Python elevated (the interpreter may live in a user-writable folder).
        if ($PSCmdlet.ShouldProcess("$dataRoot\data\user", "Move legacy allowlist.txt & co. into data\user (never overwrites)")) {
            $moved = Move-LegacyUserFiles $root "$dataRoot\data\user"
            if ($moved) { Write-Host "moved into data\user: $($moved -join ' ')" }
        }
        # Code: only SYSTEM + Administrators may write; everybody else read/execute. Inheritance is
        # propagated by Windows to the files below (including .venv). Well-known SIDs: any Windows language.
        if ($PSCmdlet.ShouldProcess($root, "Lock folder: SYSTEM/Administrators full, Users read+execute")) {
            $lockStarted = $true
            Invoke-Icacls "lock the project folder" @($root, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")
        }
        $private = @("*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")        # SYSTEM, Administrators
        if ($runUser) {
            # Runtime state the service must write (lists, history, settings, logs, pid files) - and read: runtime user
            # only. Inheritance is cut, so "Users" (inherited read from the root) can NOT read settings.json,
            # devices.json (MACs/hostnames), events, reports, .env or data\mitm.
            foreach ($d in @("data", "logs")) {
                if ($PSCmdlet.ShouldProcess("$dataRoot\$d", "Private folder: SYSTEM/Administrators full + $runUser modify, nobody else")) {
                    Invoke-Icacls "make $d private to SYSTEM, Administrators and the runtime user" (@("$dataRoot\$d", "/inheritance:r", "/grant:r") + $private + @("*${meSid}:(OI)(CI)M"))
                }
            }
            # config.json / .env are hand-edited and never written by the program: the runtime user may READ them only
            # (unless -ConfigWritable), and other local users may not read them at all (the dashboard token lives there).
            $cfgRight = if ($ConfigWritable) { "M" } else { "R" }
            foreach ($f in @("config.json", ".env")) {
                if ((Test-Path "$dataRoot\$f") -and $PSCmdlet.ShouldProcess("$dataRoot\$f", "Private file: SYSTEM/Administrators full + $runUser $(if ($ConfigWritable) { 'modify' } else { 'read-only' })")) {
                    Invoke-Icacls "restrict $f" (@("$dataRoot\$f", "/inheritance:r", "/grant:r") + $private.ForEach({ $_ -replace '\(OI\)\(CI\)', '' }) + @("*${meSid}:$cfgRight"))
                }
            }
        } else {
            # SYSTEM mode: the service runs as SYSTEM, so only SYSTEM + Administrators; you still get to READ the logs.
            foreach ($d in @("data", "logs")) {
                if ($PSCmdlet.ShouldProcess("$dataRoot\$d", "Private folder: SYSTEM/Administrators only")) {
                    $extra = if ($d -eq "logs") { @("*${meSid}:(OI)(CI)RX") } else { @() }
                    Invoke-Icacls "make $d private to SYSTEM and Administrators" (@("$dataRoot\$d", "/inheritance:r", "/grant:r") + $private + $extra)
                }
            }
            foreach ($f in @("config.json", ".env")) {
                if ((Test-Path "$dataRoot\$f") -and $PSCmdlet.ShouldProcess("$dataRoot\$f", "Private file: SYSTEM/Administrators only")) {
                    Invoke-Icacls "restrict $f" (@("$dataRoot\$f", "/inheritance:r", "/grant:r") + $private.ForEach({ $_ -replace '\(OI\)\(CI\)', '' }))
                }
            }
        }
        # Development folders are not code the service runs: keep them writable so git & co work without elevation.
        foreach ($d in $devDirs) {
            if ((Test-Path "$root\$d") -and $PSCmdlet.ShouldProcess("$root\$d", "Keep writable for $me (not part of the lock)")) {
                Invoke-Icacls "keep $d writable for you" @("$root\$d", "/grant:r", "*${meSid}:(OI)(CI)M")
            }
        }
        # The CA private key must not be readable by other local users (data\ is private already; keep the explicit ACL).
        $who = @("*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*${meSid}:(OI)(CI)F")   # SYSTEM, Administrators, you
        if ($PSCmdlet.ShouldProcess("$dataRoot\data\mitm", "Restrict CA key folder")) {
            Invoke-Icacls "restrict the CA key folder" (@("$dataRoot\data\mitm", "/inheritance:r", "/grant:r") + $who)
        }
        if ($lockStarted) {
            @{ sid = $meSid; user = $me; when = (Get-Date).ToString("s"); mode = $(if ($RunAsSystem) { "system" } else { "user" }) } |
                ConvertTo-Json | Set-Content -Path $aclMarker -Encoding UTF8
        }
    } catch {
        $err = $_.Exception.Message
        if ($lockStarted) {
            Write-Warning "Folder permissions could not be set completely - rolling the project folder back to inherited permissions."
            try { Invoke-Icacls "roll back the project folder" @($root, "/reset") } catch { Write-Warning "Rollback failed too: $($_.Exception.Message)  Fix by hand:  icacls `"$root`" /reset" }
            foreach ($p in @("$dataRoot\data", "$dataRoot\logs", "$dataRoot\config.json", "$dataRoot\.env")) {
                if (Test-Path $p) { try { Invoke-Icacls "roll back $p" @($p, "/reset") } catch { } }
            }
        }
        throw "Install aborted BEFORE any scheduled task was registered, nothing is half-locked. Cause: $err"
    }
}

# ---- 2. scheduled tasks ------------------------------------------------------------------------
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
if ($RunAsSystem) {
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
} else {
    $principal = New-ScheduledTaskPrincipal -UserId $me -LogonType S4U -RunLevel Limited
}
$trigger = New-ScheduledTaskTrigger -AtStartup
$jobs = @{ "netblock-dns" = "run_dns.ps1"; "netblock-proxy" = "run_proxy.ps1" }

# The command line of a task. With NETBLOCK_HOME set the task must see it too (tasks do not inherit your environment).
function New-TaskArgument([string]$script) {
    $base = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass"
    if (-not $nbHome) { return "$base -File `"$root\$script`"" }
    $h = $nbHome.Replace("'", "''")
    $s = "$root\$script".Replace("'", "''")
    # With -Command the process would otherwise exit 0 whatever the script returned, and Task Scheduler's RestartCount (a
    # failed action) would never fire. `exit $LASTEXITCODE` alone is not enough: it is empty ($null -> exit 0) when the script
    # never ran (missing wrapper, throw before any exit) and stale-0 after a native command succeeded and the script then
    # threw. So: keep a real exit code, and turn a failed run ($? false) with a 0/empty code into 1.
    return "$base -Command `"`$env:NETBLOCK_HOME='$h'; & '$s'; `$ok = `$?; `$c = `$LASTEXITCODE; if (-not `$ok -and -not `$c) { `$c = 1 }; exit [int]`$c`""
}

foreach ($n in $names) {
    if ($NoProxy -and $n -eq "netblock-proxy") { continue }
    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument (New-TaskArgument $jobs[$n]) -WorkingDirectory $root
    if ($PSCmdlet.ShouldProcess($n, "Register + start scheduled task as $(if ($RunAsSystem) { 'SYSTEM' } else { $me })")) {
        Register-ScheduledTask -TaskName $n -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
        Start-ScheduledTask -TaskName $n
        Write-Host "installed + started: $n  (runs as $(if ($RunAsSystem) { 'SYSTEM' } else { $me + ', limited token' }))"
    }
}

# ---- 3. optional: keep the PC awake -----------------------------------------------------------
# A PC that sleeps stops answering DNS - every device on the network loses name resolution until it wakes.
if ($PreventSleep) {
    $sb = Get-PowerSeconds "STANDBYIDLE"
    $hb = Get-PowerSeconds "HIBERNATEIDLE"
    Write-Host "-PreventSleep will set, for the ACTIVE power plan on AC power only (battery settings are not touched):" -ForegroundColor Yellow
    Write-Host ("    sleep after     : {0} -> never   (powercfg /change standby-timeout-ac 0)" -f $(if ($sb) { "$([int]($sb[0] / 60)) min" } else { "unknown" }))
    Write-Host ("    hibernate after : {0} -> never   (powercfg /change hibernate-timeout-ac 0)" -f $(if ($hb) { "$([int]($hb[0] / 60)) min" } else { "unknown" }))
    Write-Host "  Undo with:  .\install_tasks.ps1 -RestoreSleep   (also done by -Remove). Closing a laptop lid is a separate setting."
    if ($PSCmdlet.ShouldProcess("active power plan (AC)", "Never sleep / hibernate on AC power")) {
        if (-not (Test-Path $powerMarker)) {      # remember the ORIGINAL values only once, a second run must not overwrite them with 0
            @{ standby = $(if ($sb) { $sb[0] } else { $null }); hibernate = $(if ($hb) { $hb[0] } else { $null }); when = (Get-Date).ToString("s") } |
                ConvertTo-Json | Set-Content -Path $powerMarker -Encoding UTF8
        }
        & powercfg /change standby-timeout-ac 0 | Out-Null
        & powercfg /change hibernate-timeout-ac 0 | Out-Null
        Write-Host "this PC no longer sleeps or hibernates on AC power."
    }
} else {
    Write-Host "note: while this PC sleeps the whole network has no DNS. Add -PreventSleep (or set Power > Sleep = Never) if it is your DNS server."
}
Write-Host "Check with:  .\.venv\Scripts\python.exe -m netblock.healthcheck   (or: netblock doctor).  Reboot once to confirm the tasks start on their own."
