@echo off
title SecureVault - security scan
cd /d "%~dp0"
set PYTHONUTF8=1
if not exist venv (
    echo Run start.bat once first.
    pause
    exit /b 1
)
call venv\Scripts\activate.bat
echo [*] Installing the scanners (first time only)...
python -m pip install -q --disable-pip-version-check bandit pip-audit cyclonedx-bom semgrep
if not exist reports mkdir reports
echo [1/4] Bandit: Python code security checks
bandit app.py > reports\bandit.txt
echo [2/4] pip-audit: known vulnerabilities in libraries
pip-audit -r requirements.txt > reports\pip-audit.txt 2>&1
echo [3/4] SBOM: list of every component
cyclonedx-py environment --of JSON -o reports\sbom.json venv\Scripts\python.exe
echo [4/4] Semgrep: code pattern scan
semgrep scan --config p/python --config p/flask --config p/owasp-top-ten --metrics=off -o reports\semgrep.txt app.py static
if errorlevel 1 echo Semgrep could not run here. The other three reports are still complete.
echo.
echo Done. Open the vault and go to Reports, Scan results.
pause
