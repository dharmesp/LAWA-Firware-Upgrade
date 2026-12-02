@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
    echo Run run.bat first to set up the app.
    pause
    exit /b 1
)
.venv\Scripts\python -m pip install -q -r requirements.txt
echo Checking GitHub for updates...
.venv\Scripts\python update_cli.py
echo.
echo Close the app window if it is running, then start it again with run.bat.
pause
