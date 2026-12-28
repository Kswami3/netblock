# Run from an *Administrator* PowerShell. Makes EVERY program on this PC use netblock, not only the browser.
#   .\install_guard.ps1            install / update the laptop guard      (same as:  .\netblock.ps1 protect)
#   .\install_guard.ps1 -Remove    remove it and every trace of it        (same as:  .\netblock.ps1 unprotect)
#   .\install_guard.ps1 -WhatIf    only print what would be done
#
# The guard (guard\netblock-guard.ps1) runs as SYSTEM, because Windows lets only administrators change DNS rules. It is
# copied into Program Files, where ordinary users cannot change it: the project folder may be writable by your account.
param([switch]$Remove, [switch]$WhatIf)
$ErrorActionPreference = 'Stop'
$name = 'netblock-guard'                # the scheduled task, the folder and the comment on the DNS rule
$dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'netblock-guard'
$script = Join-Path $dir 'netblock-guard.ps1'
$source = Join-Path $PSScriptRoot 'guard\netblock-guard.ps1'

function Test-Admin {
    $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Everybody except SYSTEM, Administrators, TrustedInstaller and CREATOR OWNER who may change this path. By SID: the names
# are translated on other Windows languages.
function Get-Writers([string]$path) {
    $safe = 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    $write = [System.Security.AccessControl.FileSystemRights]('WriteData, AppendData, WriteAttributes, Delete, ' +
        'DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership')
    $acl = Get-Acl -LiteralPath $path
    $who = @($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value)
    foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -eq 'Allow' -and ($ace.FileSystemRights -band $write)) { $who += $ace.IdentityReference.Value }
    }
    return @($who | Where-Object { $_ -notin $safe } | Select-Object -Unique)
}

function Remove-OurRules {
    $ours = @(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq $name })
    foreach ($r in $ours) { Remove-DnsClientNrptRule -Name $r.Name -Force }
    if ($ours.Count) { try { Clear-DnsClientCache } catch { } }
}

# Disabled first, or its every-minute trigger could start it again; gone only when it has really stopped.
function Remove-GuardTask {
    if (-not (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue)) { return }
    Disable-ScheduledTask -TaskName $name | Out-Null
    Stop-ScheduledTask -TaskName $name
    for ($i = 0; $i -lt 20; $i++) {
        if ((Get-ScheduledTask -TaskName $name).State -ne 'Running') { break }
        Start-Sleep -Milliseconds 500
    }
    Unregister-ScheduledTask -TaskName $name -Confirm:$false
}

# Twice: a rule the guard was adding while it was stopped can show up a moment later, and nobody would remove it.
function Remove-RulesForGood {
    Remove-OurRules
    Start-Sleep -Seconds 1
    Remove-OurRules
}

if ($WhatIf) {
    if ($Remove) { Write-Host "WhatIf: would remove the scheduled task $name, its DNS rule and the folder $dir" }
    else { Write-Host "WhatIf: would copy the guard to $dir and start it at every boot as SYSTEM (scheduled task $name)" }
    exit 0
}
if (-not (Test-Admin)) { Write-Host 'Run this from an Administrator PowerShell.' -ForegroundColor Yellow; exit 1 }

if ($Remove) {
    $failed = 0
    # The guard first: while it runs it would put the rule back.
    try { Remove-GuardTask }
    catch { $failed = 1; Write-Host "Could not remove the scheduled task ${name}: $($_.Exception.Message)" -ForegroundColor Yellow }
    try { Remove-RulesForGood }
    catch { $failed = 1; Write-Host "Could not remove the DNS rule: $($_.Exception.Message)" -ForegroundColor Yellow }
    try { if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force } }
    catch { $failed = 1; Write-Host "Could not delete ${dir}: $($_.Exception.Message)" -ForegroundColor Yellow }
    if ($failed) { Write-Host 'Run this command again, or restart the PC first.'; exit 1 }
    Write-Host 'Laptop guard removed. Windows uses the DNS servers of your network again.'
    exit 0
}

Remove-GuardTask
Remove-RulesForGood
New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item -LiteralPath $source -Destination $script -Force
foreach ($p in $dir, $script) {
    $writers = @(Get-Writers $p)
    if ($writers.Count) {
        Write-Host "Not installed: $p can be changed by $($writers -join ', '), so it must not run as SYSTEM." -ForegroundColor Yellow
        exit 1
    }
}

$exe = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
$arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`""
$action = New-ScheduledTaskAction -Execute $exe -Argument $arguments
# Every minute as well as at boot: a guard that was stopped comes back, and removes its old rule if netblock is gone.
$triggers = @((New-ScheduledTaskTrigger -AtStartup),
              (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)))
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Seconds 0)
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $name -Action $action -Trigger $triggers -Principal $principal -Settings $settings `
    -Description 'Sends all DNS lookups of this PC to netblock while it answers.' -Force | Out-Null
Start-ScheduledTask -TaskName $name

for ($i = 0; $i -lt 20; $i++) {
    if (@(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq $name }).Count) {
        Write-Host 'Done: every program on this PC now uses netblock. Undo with:  .\netblock.ps1 unprotect' -ForegroundColor Green
        exit 0
    }
    Start-Sleep -Seconds 1
}
Write-Host 'The guard is installed, but not active yet: it switches on by itself as soon as netblock answers.' -ForegroundColor Yellow
Write-Host 'Check with:  .\netblock.ps1 status    (a VPN that controls DNS also keeps it off)'
exit 0
