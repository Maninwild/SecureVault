@echo off
rem Start SecureVault so a phone or laptop on the same Wi-Fi can open it.
rem Use only on networks you trust. Allow Python on PRIVATE networks if Windows Firewall asks.
call "%~dp0start.bat" --lan %*
