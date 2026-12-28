@echo off
setlocal
rem Turnkey launcher for Netblock on Windows.
rem Double-click this file: runs first-time setup automatically if needed, then opens the Control Panel.
cd /d "%~dp0"

if exist "%~dp0dist\netblock.exe" (
    start "" "%~dp0dist\netblock.exe"
    exit /b 0
)

if not exist "%~dp0.venv\Scripts\python.exe" (
    echo.
    echo  ============================================================
    echo   Netblock - First-time automatic setup
    echo  ============================================================
    echo  Creating virtual environment, installing dependencies, and
    echo  downloading block lists. This only runs once...
    echo.
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1"
    if errorlevel 1 (
        echo.
        echo  Setup did not finish. Review the message above and try again.
        pause
        exit /b 1
    )
)

if exist "%~dp0.venv\Scripts\pythonw.exe" (
    start "" "%~dp0.venv\Scripts\pythonw.exe" "%~dp0netblock_gui.py"
    exit /b 0
)

if exist "%~dp0.venv\Scripts\python.exe" (
    start "" "%~dp0.venv\Scripts\python.exe" "%~dp0netblock_gui.py"
    exit /b 0
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0netblock.ps1" menu
pause
