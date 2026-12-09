param([Parameter(Mandatory=$true)][string]$Tag)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Version.ps1')
$version = Get-SideysVersion
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
if ($Tag -cne $version.Tag) { throw "Tag $Tag does not match $($version.Tag) in AssemblyInfo.cs." }
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $vswhere)) { throw 'Visual Studio Build Tools not found.' }
$msbuild = @(& $vswhere -latest -products '*' -requires Microsoft.Component.MSBuild -find 'MSBuild\Current\Bin\MSBuild.exe') | Select-Object -First 1
if (-not $msbuild -or -not (Test-Path -LiteralPath $msbuild)) { throw 'MSBuild not found.' }
# Build only; do not launch Sideys, change routes, run tests, or request UAC.
& $msbuild Sideys.csproj /nologo /m /nr:false /t:Rebuild /p:Configuration=Release /p:Platform=AnyCPU /verbosity:minimal
if ($LASTEXITCODE -ne 0) { throw "MSBuild failed: $LASTEXITCODE" }
$exe = Join-Path $root 'bin\Release\Sideys.exe'
$info = [Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
if ($info.FileVersion -cne $version.FileVersion -or $info.ProductVersion -cne $version.Version -or [Reflection.AssemblyName]::GetAssemblyName($exe).Version.ToString() -cne $version.FileVersion) { throw 'Built EXE version mismatch.' }
$out = Join-Path $root 'bin\release-package'
[void][IO.Directory]::CreateDirectory($out)
$stage = Join-Path $out ([Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($stage)
try {
    foreach ($file in @('Sideys.exe','Sideys.exe.config','catalog.json')) {
        $source = Join-Path $root ('bin\Release\'+$file)
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Missing build output: $file" }
        Copy-Item -LiteralPath $source -Destination $stage
    }
    Copy-Item -LiteralPath (Join-Path $root 'LICENSE') -Destination $stage
    if ((Get-FileHash -LiteralPath (Join-Path $stage 'catalog.json')).Hash -cne (Get-FileHash -LiteralPath (Join-Path $root 'catalog.json')).Hash) { throw 'Bundled catalog mismatch.' }
    @("Sideys $($version.Version)", '', 'Extract ALL files to a folder. Run Sideys.exe.', 'Requires Windows and .NET Framework 4.8; administrator rights are needed for routing.', 'Keep your VPN connected and select the intended physical adapter.', 'Close Sideys normally before replacing its files.', 'Unsigned executable. User data is stored separately in %LOCALAPPDATA%\RouteMyHide.', 'Documentation: https://github.com/Baszil/Sideys') | Set-Content -LiteralPath (Join-Path $stage 'START_HERE.txt') -Encoding UTF8
    $name = "Sideys-$($version.Version)-Windows.zip"
    $zip = Join-Path $out $name
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -Force
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $expected = @('Sideys.exe','Sideys.exe.config','catalog.json','LICENSE','START_HERE.txt') | Sort-Object
        $actual = @($archive.Entries | ForEach-Object {$_.FullName} | Sort-Object)
        if (($actual -join '|') -cne ($expected -join '|')) { throw 'Unexpected ZIP contents.' }
    } finally { $archive.Dispose() }
    $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $name" | Set-Content -LiteralPath (Join-Path $out ($name+'.sha256')) -Encoding ASCII
    @("## Sideys $($version.Version)", '', 'Portable Windows build. Extract the entire ZIP and run Sideys.exe.', 'Requires .NET Framework 4.8 and administrator rights. No Visual Studio required.', '', 'ZIP checksum: see the accompanying SHA-256 file.', 'The executable is unsigned. See README for limitations and historical validation.', '', 'Скачать ZIP, распаковать все файлы и запустить Sideys.exe.') | Set-Content -LiteralPath (Join-Path $out 'release-notes.md') -Encoding UTF8
    Write-Host "Release package: $zip"
} finally { Remove-Item -LiteralPath $stage -Recurse -Force }
