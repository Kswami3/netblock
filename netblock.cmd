@echo off
rem Double-click Launch-Netblock.cmd for the graphical Control Panel (auto-setup on first run).
rem Double-click netblock.cmd for the CLI menu, or:  netblock start | stop | status | open | gui | info | update | install ...
rem Runs netblock.ps1 with the execution policy bypassed for this one process only (no system change).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0netblock.ps1" %*
if "%~1"=="" pause
