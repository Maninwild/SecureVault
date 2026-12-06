@echo off
title SecureVault
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
    echo Python is not installed or not on PATH. Install it from https://www.python.org/downloads/
    pause
    exit /b 1
)

if not exist venv (
    echo [*] Creating virtual environment...
    python -m venv venv || goto :fail
)
call venv\Scripts\activate.bat
echo [*] Checking dependencies...
python -m pip install -q --disable-pip-version-check -r requirements.txt || goto :fail

start "" https://localhost:8443
python app.py %*
pause
exit /b 0

:fail
echo [!] Setup failed. See the errors above. The first run needs an internet connection.
pause
exit /b 1
