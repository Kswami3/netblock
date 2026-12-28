# Run ONCE from an *Administrator* PowerShell. Lets other devices on your LAN reach the filter.
# Scoped to the local subnet only; remove with:  Remove-NetFirewallRule -DisplayName "netblock*"
#   .\setup_firewall.ps1                       rules apply to the 'Private' network profile only
#   .\setup_firewall.ps1 -IncludeDomain        also apply on 'Domain' networks (opt-in: only if this PC is
#                                              domain-joined AND your home LAN is detected as a domain network)
#   .\setup_firewall.ps1 -SetNetworkPrivate    ALSO switch the network this PC is connected to from 'Public' to
#                                              'Private' (opt-in, asks first; -Force skips the question)
#   .\setup_firewall.ps1 -WhatIf               show what would be changed, change nothing
# Never enable the rules on the 'Public' profile (cafes, hotels): that would expose DNS / proxy there.
#
# WHY -SetNetworkPrivate EXISTS: Windows classes many home Wi-Fi networks as 'Public' by default. The rules above then
# do nothing, other devices cannot reach this DNS server, and the whole LAN silently loses name resolution. Only use
# the switch on a network you trust (your own home / office LAN): 'Private' also turns on network discovery and
# file-sharing prompts for that network. It is never done unless you pass the switch.
[CmdletBinding(SupportsShouldProcess)]
param([switch]$IncludeDomain, [switch]$SetNetworkPrivate, [switch]$Force)
$ErrorActionPreference = "Stop"
$profiles = if ($IncludeDomain) { "Private,Domain" } else { "Private" }
foreach ($r in @(
    @{N="netblock DNS UDP"; P="UDP"; Port=53},
    @{N="netblock DNS TCP"; P="TCP"; Port=53},
    @{N="netblock proxy";   P="TCP"; Port=8080},
    @{N="netblock pac";     P="TCP"; Port=8081},
    @{N="netblock wireguard"; P="UDP"; Port=51820})) {
    if (-not (Get-NetFirewallRule -DisplayName $r.N -ErrorAction SilentlyContinue)) {
        if ($PSCmdlet.ShouldProcess($r.N, "Add inbound allow rule ($($r.P) $($r.Port), LocalSubnet, profile $profiles)")) {
            New-NetFirewallRule -DisplayName $r.N -Direction Inbound -Action Allow -Protocol $r.P `
                -LocalPort $r.Port -RemoteAddress LocalSubnet -Profile $profiles | Out-Null
            Write-Host "added rule: $($r.N)"
        }
    }
}

# The connected networks that are classed 'Public' (rules do nothing there).
function Get-PublicConnections {
    try {
        return @(Get-NetConnectionProfile | Where-Object {
            "$($_.NetworkCategory)" -eq "Public" -and ("$($_.IPv4Connectivity)" -ne "Disconnected" -or "$($_.IPv6Connectivity)" -ne "Disconnected") })
    } catch { return @() }
}

$pub = Get-PublicConnections
foreach ($p in $pub) {
    Write-Warning "Network '$($p.Name)' is classed as Public: the netblock rules do NOT apply to it. Fix: re-run with -SetNetworkPrivate, or: Set-NetConnectionProfile -InterfaceIndex $($p.InterfaceIndex) -NetworkCategory Private"
}

if ($SetNetworkPrivate) {
    if (-not $pub) { Write-Host "-SetNetworkPrivate: no connected network is classed Public - nothing to change." }
    foreach ($p in $pub) {
        $what = "Change network '$($p.Name)' (interface $($p.InterfaceIndex)) from Public to Private"
        Write-Host "will do: $what" -ForegroundColor Yellow
        Write-Host "         (Private = a network you trust: discovery and sharing prompts turn on. Do NOT do this on a cafe / hotel / guest network.)"
        if ($PSCmdlet.ShouldProcess("$($p.Name)", $what)) {          # -WhatIf stops here; otherwise ask (unless -Force)
            $go = $Force -or $PSCmdlet.ShouldContinue("Is '$($p.Name)' a network you trust (your own home / office LAN)?", "Switch network to Private")
            if ($go) {
                Set-NetConnectionProfile -InterfaceIndex $p.InterfaceIndex -NetworkCategory Private
                Write-Host "'$($p.Name)' is now Private."
            } else { Write-Host "left '$($p.Name)' as Public." }
        }
    }
}
Write-Host "Done. Make sure your Wi-Fi network is set to the 'Private' profile (check: .\netblock.ps1 doctor)."
