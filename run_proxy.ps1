# Start the filtering proxy (page-level blocking: URL rules, element hiding, cookie banners, ...).
#
#   .\run_proxy.ps1              classic HTTP proxy on config proxy.listen_host:listen_port (default 127.0.0.1:8080)
#   .\run_proxy.ps1 -Wireguard   WireGuard mode: devices import a VPN profile instead of setting a proxy, and ALL
#                                their traffic (apps included) passes through the filter. Prints the profile/QR.
#
# The CA certificate + private key live in data\mitm (see README; keep that folder private).
# $env:NETBLOCK_HOME moves config.json / data\ / logs\ away from the code folder (same rule as netblock.config).
param([switch]$Wireguard, [int]$WgPort = 51820)
Set-Location $PSScriptRoot
$nbHome = ("$env:NETBLOCK_HOME").Trim()
$dataRoot = if ($nbHome) { $nbHome } else { $PSScriptRoot }
$conf = Join-Path $dataRoot "data\mitm"
New-Item -ItemType Directory -Force $conf | Out-Null
# stream_large_bodies: bodies above 5 MB (downloads, video) are streamed through instead of buffered in RAM;
# the addon only rewrites HTML pages, so nothing it needs is lost (an HTML page over 5 MB is left alone).
# flow_detail=0: mitmdump otherwise logs one line per request (every URL you visit) - that would fill the run\proxy.out.log
# that `netblock start` redirects this output to, without limit, and record browsing history even with events.store_domains=false.
# The exit code of mitmdump is the exit code of this script (Task Scheduler restarts a task whose action fails).
if (-not (Test-Path .\.venv\Scripts\python.exe) -or -not (Test-Path .\.venv\Scripts\mitmdump.exe)) {
    [Console]::Error.WriteLine("netblock: .venv\Scripts\mitmdump.exe not found - run .\netblock.ps1 setup"); exit 1
}
$common = @("-s", "$PSScriptRoot\netblock\proxy_addon.py", "--set", "confdir=$conf", "--set", "connection_strategy=lazy",
            "--set", "stream_large_bodies=5m", "--set", "flow_detail=0")
# A WireGuard or custom invocation is independent of the normal background service.
$env:NETBLOCK_WRAPPER_PID = if (-not $Wireguard -and $args.Count -eq 0) { "$PID" } else { $null }
if ($Wireguard) {
    .\.venv\Scripts\mitmdump.exe @common --mode "wireguard@$WgPort" @args
    exit $LASTEXITCODE
} else {
    $cfg = .\.venv\Scripts\python.exe -c "from netblock.config import load_config; p=load_config()['proxy']; print(p['listen_host'], p['listen_port'])"
    if ($LASTEXITCODE -ne 0) { [Console]::Error.WriteLine("netblock: could not read the proxy settings from config.json (exit $LASTEXITCODE)"); exit $LASTEXITCODE }
    $h, $p = (@($cfg)[-1]) -split ' '
    .\.venv\Scripts\mitmdump.exe @common --listen-host $h --listen-port $p @args
    exit $LASTEXITCODE
}
