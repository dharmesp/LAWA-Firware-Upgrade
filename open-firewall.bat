@echo off
rem Optional: lets other PCs on your network reach this app through Windows Firewall (TCP 8080, private and domain networks only).
rem Needs "Run as administrator". Remove the rule later with:
rem     netsh advfirewall firewall delete rule name="LAWA Firmware Upgrade"
net session >nul 2>&1
if errorlevel 1 (
    echo Please right-click this file and choose "Run as administrator".
    pause
    exit /b 1
)
netsh advfirewall firewall delete rule name="LAWA Firmware Upgrade" >nul 2>&1
netsh advfirewall firewall add rule name="LAWA Firmware Upgrade" dir=in action=allow protocol=TCP localport=8080 profile=private,domain
echo.
echo Done. Teammates can now open https://%COMPUTERNAME%:8080
echo Restrict WHO may connect in the app: Settings > Network access.
pause
