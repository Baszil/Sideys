@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0RC15_Complete.ps1" %*
set "RC=%ERRORLEVEL%"
echo.
echo RC15 COMPLETE exit code: %RC%
pause
exit /b %RC%
