@echo off
setlocal
cd /d "%~dp0"

set "PY_EXE=.\venv\Scripts\python.exe"
if not exist "%PY_EXE%" (
    where python >nul 2>nul
    if errorlevel 1 (
        echo [ERROR] Neither .\venv\Scripts\python.exe nor system python was found.
        echo Run: python -m venv venv ^&^& .\venv\Scripts\pip.exe install -r requirements.txt
        pause
        exit /b 1
    )
    set "PY_EXE=python"
)

set "WATCH_FLAG=--dry-run"
if /I "%~1"=="--live" (
    set "WATCH_FLAG="
    echo [AEGISTRIAGE] Starting in LIVE containment mode (requires Administrator)...
) else (
    echo [AEGISTRIAGE] Starting in safe --dry-run mode (pass --live for active firewall blocking)...
)

start "AegisTriage Engine" "%PY_EXE%" -u main.py --watch %WATCH_FLAG%
timeout /t 2 /nobreak >nul
start "" "http://localhost:8501"
"%PY_EXE%" -m streamlit run dashboard.py --server.port 8501 --server.headless true
