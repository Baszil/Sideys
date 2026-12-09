@echo off
setlocal
cd /d "%~dp0"
powershell -NoProfile -Command "if ((New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {exit 0} else {exit 1}"
if not errorlevel 1 goto Elevated
set "RMH_BUILD=%~f0"
set "RMH_BUILD_ARG=%~1"
powershell -NoProfile -Command "$ErrorActionPreference='Stop'; if ($env:RMH_BUILD_ARG -eq '/test') { $process=Start-Process -FilePath $env:RMH_BUILD -ArgumentList '/test' -Verb RunAs -Wait -PassThru } else { $process=Start-Process -FilePath $env:RMH_BUILD -Verb RunAs -Wait -PassThru }; exit $process.ExitCode"
exit /b %errorlevel%
:Elevated
chcp 65001 >nul
echo [BUILD] Elevated process started.
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; . .\scripts\Version.ps1; Write-Host ('Building Sideys '+(Get-SideysVersion).Version)"
if errorlevel 1 goto Failed
set "MSBUILD_EXE="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
  for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.Component.MSBuild -find MSBuild\Current\Bin\MSBuild.exe`) do if not defined MSBUILD_EXE set "MSBUILD_EXE=%%I"
)
if not defined MSBUILD_EXE for /f "delims=" %%I in ('where MSBuild.exe 2^>nul') do if not defined MSBUILD_EXE set "MSBUILD_EXE=%%I"
if not defined MSBUILD_EXE (
  echo MSBuild not found. Install .NET desktop development and .NET Framework 4.8 targeting pack.
  goto Failed
)
echo [BUILD] Closing previous RouteMyHide safely.
powershell -NoProfile -Command "$ErrorActionPreference='Stop'; $processes=@(Get-Process -Name Sideys,RouteMyHide -ErrorAction SilentlyContinue); if($processes.Count -gt 0){ try { $signal=[System.Threading.EventWaitHandle]::OpenExisting('Local\RouteMyHide.Shutdown'); [void]$signal.Set(); $signal.Dispose() } catch [System.Threading.WaitHandleCannotBeOpenedException] {}; foreach($process in $processes){ if($process.HasExited){continue}; [void]$process.CloseMainWindow(); if(-not $process.WaitForExit(60000)){throw 'RouteMyHide did not close safely. Check its window.'} } }; exit 0"
if errorlevel 1 goto Failed
if exist "bin\Release\Sideys.exe" del /f /q "bin\Release\Sideys.exe"
if exist "bin\Release\Sideys.exe" (
  echo Cannot delete old executable.
  goto Failed
)
echo [BUILD] Removing intermediate WPF files.
if exist "obj" rd /s /q "obj"
if exist "obj" (
  echo Cannot remove WPF build cache.
  goto Failed
)
echo [BUILD] Running MSBuild.
"%MSBUILD_EXE%" Sideys.csproj /nologo /m /nr:false /t:Rebuild /p:Configuration=Release /p:Platform=AnyCPU /verbosity:minimal /p:PreferredUILang=en-US
if errorlevel 1 goto InvalidOutput
echo [BUILD] Verifying executable.
call "%~dp0VerifyBuild.cmd"
if errorlevel 1 goto InvalidOutput
echo Build OK: "%CD%\bin\Release\Sideys.exe"
exit /b 0
:InvalidOutput
if exist "bin\Release\Sideys.exe" del /f /q "bin\Release\Sideys.exe"
:Failed
echo Build failed. No launch.
if /i not "%~1"=="/test" pause
exit /b 1
