@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Python environment was not found. Please run the setup commands from README first.
    pause
    exit /b 1
)

".venv\Scripts\python.exe" -m phishing_triage.launcher --stop
if errorlevel 1 (
    echo.
    echo Stop failed. See logs\launcher.log for details.
    pause
    exit /b 1
)
