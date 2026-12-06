@echo off
title SecureVault - trust certificate
cd /d "%~dp0"
if not exist data\ca.pem (
    echo Run start.bat once first, so the certificate exists.
    pause
    exit /b 1
)
net session >nul 2>&1
if errorlevel 1 (
    echo Asking Windows for administrator permission. Click Yes.
    powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'"
    exit /b
)
echo Adding the SecureVault local certificate for this computer.
echo Browsers such as Chrome, Edge and Opera only trust certificates added this way.
echo.
certutil -addstore Root data\ca.pem
echo.
echo Done. Fully restart your browser (type chrome://restart or edge://restart in the address bar),
echo then open https://localhost:8443 again.
echo To undo later: run certlm.msc, open Trusted Root Certification Authorities,
echo and delete "SecureVault local authority".
pause
