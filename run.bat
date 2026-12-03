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
.venv\Scripts\python make_cert.py
if errorlevel 1 (
    echo Could not create the HTTPS certificate.
    pause
    exit /b 1
)
set HOSTARG=0.0.0.0
if not "%PHONEUPGRADE_HOST%"=="" set HOSTARG=%PHONEUPGRADE_HOST%
start "" cmd /c "timeout /t 3 >nul & start https://127.0.0.1:8080"
.venv\Scripts\python -m uvicorn app:app --http gate:GatedProtocol --host %HOSTARG% --port 8080 --ssl-keyfile certs\server.key --ssl-certfile certs\server.crt --timeout-graceful-shutdown 3 <nul
if errorlevel 1 pause
