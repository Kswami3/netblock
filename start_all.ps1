# Deprecated: kept so old shortcuts keep working. It no longer starts anything itself - two uncoordinated ways to start
# the services competed for port 53 (and for the boot tasks made by `install`). It now just calls `netblock.ps1 start`,
# which starts the boot tasks when they exist and hidden background processes otherwise (same wrapper scripts, one owner).
param([switch]$NoProxy)
Write-Host "start_all.ps1 is deprecated - running:  .\netblock.ps1 start   (see also: .\netblock.ps1 status | info | stop)"
if ($NoProxy) { & "$PSScriptRoot\netblock.ps1" start -NoProxy } else { & "$PSScriptRoot\netblock.ps1" start }
exit $LASTEXITCODE
