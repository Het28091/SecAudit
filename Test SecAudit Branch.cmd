@echo off
setlocal
cd /d "%~dp0"
pyw -3.14 -I "%~dp0launcher.py" --preview
if errorlevel 1 (
 echo SecAudit could not launch. Check Python 3.14 with Tk and the Windows Python launcher.
 pause
)
