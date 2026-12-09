@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Git_Workflow.ps1" -Mode CommitPush
set "RESULT=%ERRORLEVEL%"
echo.
if not "%RESULT%"=="0" echo Git operation failed. Exit code: %RESULT%
pause
exit /b %RESULT%
