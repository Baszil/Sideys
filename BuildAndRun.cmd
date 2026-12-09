@echo off
setlocal
cd /d "%~dp0"
powershell -NoProfile -Command "if ((New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {exit 0} else {exit 1}"
if not errorlevel 1 goto Elevated
set "RMH_ENTRY=%~f0"
powershell -NoProfile -Command "$ErrorActionPreference='Stop'; Start-Process -FilePath $env:RMH_ENTRY -Verb RunAs; exit 0"
exit /b %errorlevel%
:Elevated
call "%~dp0Build.cmd"
if errorlevel 1 exit /b 1
call "%~dp0Run.cmd"
exit /b %errorlevel%
