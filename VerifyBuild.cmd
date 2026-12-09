@echo off
setlocal
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; . .\scripts\Version.ps1; $expected=(Get-SideysVersion).FileVersion; $path=(Resolve-Path -LiteralPath 'bin\Release\Sideys.exe').Path; $version=[System.Diagnostics.FileVersionInfo]::GetVersionInfo($path).FileVersion; Write-Host ('EXE version: '+$version+' | '+$path); if ($version -ne $expected) { Write-Error 'Unexpected executable version. Rebuild required.'; exit 1 }; exit 0"
exit /b %errorlevel%
