@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0RC17_Complete.ps1" %*
set "RC=%ERRORLEVEL%"
echo.
echo RC17 COMPLETE exit code: %RC%
pause
exit /b %RC%
