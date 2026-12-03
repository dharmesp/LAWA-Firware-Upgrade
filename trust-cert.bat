@echo off
cd /d "%~dp0"
if not exist certs\server.crt (
    echo No certificate yet - start run-https.bat once first.
    pause
    exit /b 1
)
echo Windows will ask you to confirm adding this app's certificate to YOUR user's trusted certificates.
echo After that, Chrome and Edge open https://127.0.0.1:8080 without a warning.
certutil -user -addstore Root certs\server.crt
echo.
echo Restart your browser, then open https://127.0.0.1:8080
pause
