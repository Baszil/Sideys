@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0CaptureState.ps1"
set "CAPTURE_EXIT=%ERRORLEVEL%"
echo Capture exit code: %CAPTURE_EXIT%
pause
exit /b %CAPTURE_EXIT%
