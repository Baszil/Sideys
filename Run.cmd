@echo off
setlocal
cd /d "%~dp0"
call "%~dp0VerifyBuild.cmd"
if errorlevel 1 (
  echo Run Build.cmd first. Old executable will not be launched.
  pause
  exit /b 1
)
start "" /D "%~dp0bin\Release" "%~dp0bin\Release\Sideys.exe"
