@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0RC14_Profile.ps1"
set "RC=%ERRORLEVEL%"
echo.
echo RC14 PROFILE exit code: %RC%
pause
exit /b %RC%
