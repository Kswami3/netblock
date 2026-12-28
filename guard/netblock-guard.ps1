# netblock laptop guard. Installed by install_guard.ps1 into an administrator-only folder and run as SYSTEM.
#
# While netblock on this PC answers, one Windows DNS rule (NRPT, namespace ".") sends every lookup of every program to
# 127.0.0.1. When netblock stops answering, the rule is removed within seconds, so Windows uses the network's own DNS
# again and the internet keeps working. Undo everything:  .\netblock.ps1 unprotect
#
# It takes no input except netblock's answer on 127.0.0.1, and reads no file.
param([switch]$Library)                 # -Library: only define the functions (tests)
$ErrorActionPreference = 'Stop'
$Tag = 'netblock-guard'                 # the comment that marks our rule; no other rule is ever touched
$HealthName = 'health.netblock.internal'
$LogFile = Join-Path $PSScriptRoot 'guard.log'
$AddAfter = 3                           # healthy checks in a row before the rule is added
$RemoveAfter = 2                        # failed checks in a row before it is removed
$LookEvery = 15                         # checks between two looks at the rule table

function Write-GuardLog([string]$Text) {
    try {
        $full = (Test-Path -LiteralPath $LogFile) -and (Get-Item -LiteralPath $LogFile).Length -gt 1MB
        if ($full) { Clear-Content -LiteralPath $LogFile }
        Add-Content -LiteralPath $LogFile -Value ('{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $Text) -Encoding UTF8
    } catch { }                         # a full disk must not stop the guard
}

# True only when netblock itself answers its health name with 127.0.0.1 within a second.
function Test-Netblock([int]$Port = 53) {
    $q = New-Object System.Collections.Generic.List[byte]
    $id = Get-Random -Minimum 0 -Maximum 65536
    $q.AddRange([byte[]](($id -shr 8), ($id -band 255), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))
    foreach ($label in $HealthName.Split('.')) {
        $q.Add([byte]$label.Length)
        $q.AddRange([Text.Encoding]::ASCII.GetBytes($label))
    }
    $q.AddRange([byte[]](0, 0, 1, 0, 1))                            # end of name, type A, class IN
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = 1000
        $udp.Connect('127.0.0.1', $Port)
        [void]$udp.Send($q.ToArray(), $q.Count)
        $from = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $a = $udp.Receive([ref]$from)
        # same id, a reply without error, exactly one answer
        if ($a.Length -lt $q.Count + 12 -or $a[0] -ne $q[0] -or $a[1] -ne $q[1]) { return $false }
        if (-not ($a[2] -band 0x80) -or ($a[3] -band 0x0F) -or $a[6] -ne 0 -or $a[7] -ne 1) { return $false }
        $p = $q.Count                                               # behind the echoed question: the answer's name
        while ($a[$p] -ne 0 -and $a[$p] -lt 0xC0) { $p += $a[$p] + 1 }
        $p += $(if ($a[$p] -ge 0xC0) { 2 } else { 1 })
        if ($a.Length -lt $p + 14) { return $false }
        return (($a[$p..($p + 3)] -join '.') -eq '0.1.0.1' -and ($a[($p + 8)..($p + 13)] -join '.') -eq '0.4.127.0.0.1')
    } catch { return $false } finally { $udp.Close() }
}

# Counts healthy / failed checks and says what to do now: 'add', 'remove' or 'none'.
function Step-Guard($State, [bool]$Healthy) {
    if ($Healthy) { $State.Good++; $State.Bad = 0 } else { $State.Bad++; $State.Good = 0 }
    if (-not $State.Active -and $State.Good -ge $AddAfter) { return 'add' }
    # Also when the rule is believed to be off, now and then: a rule that is on with netblock dead means no internet.
    if ($State.Bad -ge $RemoveAfter -and ($State.Active -or ($State.Bad - $RemoveAfter) % $LookEvery -eq 0)) { return 'remove' }
    return 'none'
}

# Callers wrap these two in @( ): PowerShell unwraps a single rule, and a rule object has no .Count.
function Get-OurRule { Get-DnsClientNrptRule | Where-Object { $_.Comment -eq $Tag } }

# A rule for every name that somebody else made (a VPN): it wins, always.
function Get-ForeignRule { Get-DnsClientNrptRule | Where-Object { $_.Comment -ne $Tag -and @($_.Namespace) -contains '.' } }

# Its own error handling: a cache that cannot be emptied must not hide that a rule was added or removed.
function Clear-Cache {
    try { Clear-DnsClientCache } catch { Write-GuardLog "could not empty the DNS cache: $($_.Exception.Message)" }
}

# True when our rule is active afterwards. After $false the caller removes whatever may have been added.
function Add-GuardRule {
    try {
        if (@(Get-ForeignRule).Count) { return $false }
        if (@(Get-OurRule).Count) { return $true }
        Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -Comment $Tag | Out-Null
        Clear-Cache
        return $true
    } catch { Write-GuardLog "could not add the DNS rule: $($_.Exception.Message)"; return $false }
}

# True when no rule of ours is left.
function Remove-GuardRule {
    try {
        $ours = @(Get-OurRule)
        foreach ($r in $ours) { Remove-DnsClientNrptRule -Name $r.Name -Force }
        if ($ours.Count) { Clear-Cache }
        return $true
    } catch { Write-GuardLog "could not remove the DNS rule: $($_.Exception.Message)"; return $false }
}

function Start-Guard([int]$Rounds = 0, [int]$WaitMs = 2000, [scriptblock]$Probe = { Test-Netblock }) {
    $state = @{ Good = 0; Bad = 0; Active = $false }
    try {
        # A guard that was killed may have left its rule behind, and netblock may be gone since.
        $state.Active = -not (Remove-GuardRule)
        $blocked = $false
        for ($n = 1; $Rounds -eq 0 -or $n -le $Rounds; $n++) {
            $healthy = $false
            try { $healthy = [bool](& $Probe) } catch { }
            switch (Step-Guard $state $healthy) {
                'add' {
                    if (Add-GuardRule) {
                        $state.Active = $true; $blocked = $false
                        Write-GuardLog 'on: every lookup goes to netblock'
                    } else {
                        $state.Good = 0
                        $state.Active = -not (Remove-GuardRule)
                        if (-not $blocked) { Write-GuardLog 'waiting: another DNS rule for every name is active (VPN?)' }
                        $blocked = $true
                    }
                }
                'remove' {
                    $was = $state.Active
                    $state.Active = -not (Remove-GuardRule)
                    if ($was -and -not $state.Active) {
                        Write-GuardLog 'off: netblock does not answer - Windows uses the network DNS'
                    }
                }
                default {
                    if ($state.Active -and $n % $LookEvery -eq 0) {
                        try {
                            if (@(Get-ForeignRule).Count) {
                                if (Remove-GuardRule) {
                                    $state.Active = $false
                                    Write-GuardLog 'off: another DNS rule for every name appeared (VPN?)'
                                }
                            } elseif (-not @(Get-OurRule).Count) { $state.Active = $false }
                        } catch { }
                    }
                }
            }
            Start-Sleep -Milliseconds $WaitMs
        }
    } finally { [void](Remove-GuardRule) }
}

if (-not $Library) { Start-Guard }
