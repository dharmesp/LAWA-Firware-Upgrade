@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
    echo Creating virtual environment...
    python -m venv .venv
    if errorlevel 1 (
        echo Python 3.10+ is required and must be on PATH.
        pause
        exit /b 1
    )
    echo Installing dependencies...
    .venv\Scripts\python -m pip install -r requirements.txt
)
.venv\Scripts\python -m pip install -q -r requirements.txt
start "" cmd /c "timeout /t 3 >nul & start http://127.0.0.1:8080"
.venv\Scripts\python -m uvicorn app:app --host 127.0.0.1 --port 8080 --timeout-graceful-shutdown 3 <nul
if errorlevel 1 pause
