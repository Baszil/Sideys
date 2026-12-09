@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0RC16_Complete.ps1" %*
set "RC=%ERRORLEVEL%"
echo.
echo RC16 COMPLETE exit code: %RC%
pause
exit /b %RC%
