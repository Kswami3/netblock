# Start the DNS filter (port 53). Extra args are passed through, e.g.  .\run_dns.ps1 --port 5353
Set-Location $PSScriptRoot
# The exit code of the server is the exit code of this script: Task Scheduler (RestartCount, see install_tasks.ps1)
# only restarts a task whose action fails, so a crash or a failed port-53 bind (exit 1) must not turn into exit 0.
$py = ".\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) { [Console]::Error.WriteLine("netblock: $py not found - run .\netblock.ps1 setup"); exit 1 }
# Only a default launch can be recovered if this wrapper exits unexpectedly.
$env:NETBLOCK_WRAPPER_PID = if ($args.Count -eq 0) { "$PID" } else { $null }
& $py -m netblock.dns_server @args
exit $LASTEXITCODE
