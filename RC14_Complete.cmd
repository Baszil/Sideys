@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0RC14_Complete.ps1" %*
set "RC=%ERRORLEVEL%"
echo.
echo RC14 COMPLETE exit code: %RC%
pause
exit /b %RC%
