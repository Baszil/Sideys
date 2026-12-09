@echo off
setlocal
cd /d "%~dp0"
powershell -NoProfile -Command "$ErrorActionPreference='Stop'; $path=(Resolve-Path -LiteralPath 'bin\Release\Sideys.exe').Path; $version=[System.Diagnostics.FileVersionInfo]::GetVersionInfo($path).FileVersion; Write-Host ('EXE version: '+$version+' | '+$path); if ($version -ne '1.0.0.13') { Write-Error 'Unexpected executable version. Rebuild required.'; exit 1 }; exit 0"
exit /b %errorlevel%
