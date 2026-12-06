@echo off
title SecureVault - restore backup
cd /d "%~dp0"
if "%~1"=="" (
    echo Drag a .svbak backup file onto restore.bat,
    echo or run:  restore.bat path\to\backup.svbak
    pause
    exit /b 1
)
echo Close the SecureVault window first if the vault is running.
pause
call venv\Scripts\activate.bat
python app.py --restore "%~1"
pause
