@echo off
setlocal
powershell.exe -NoProfile -File "%~dp0Stop-SecAudit.ps1"
if errorlevel 1 pause
