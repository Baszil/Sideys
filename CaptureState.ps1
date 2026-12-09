param([ValidateSet('','normal','before-reconnect','after-reconnect','before-reboot','after-reboot','dns','bypass-off','other')][string]$Stage='')
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'scripts\Version.ps1')
$sourceVersion=Get-SideysVersion
if (!$Stage) {
    Write-Host ('Sideys '+$sourceVersion.Version+' - practical state capture (read-only)')
    Write-Host '1. Normal operation / browser check'
    Write-Host '2. Before VPN reconnect'
    Write-Host '3. After VPN reconnect'
    Write-Host '4. Before reboot'
    Write-Host '5. After reboot'
    Write-Host '6. Live DNS observation'
    Write-Host '7. Bypass disabled'
    $choices=@{'1'='normal';'2'='before-reconnect';'3'='after-reconnect';'4'='before-reboot';'5'='after-reboot';'6'='dns';'7'='bypass-off'}
    $choice=Read-Host 'Select stage (1-7)'
    if (!$choices.ContainsKey($choice)) { Write-Host 'Cancelled: no files written.'; exit 1 }
    $Stage=$choices[$choice]
}
$root=Join-Path $PSScriptRoot 'TestReports\Practical'
$stamp=Get-Date -Format 'yyyyMMdd-HHmmssfff'
$dir=Join-Path $root ($stamp+'-'+$Stage)
New-Item -ItemType Directory -Path $dir -Force | Out-Null
$errors=New-Object 'System.Collections.Generic.List[string]'
function Save-Section([string]$Name,[scriptblock]$Action) {
    Write-Host ('Reading '+$Name+' ...')
    try { & $Action | Out-File -LiteralPath (Join-Path $dir $Name) -Encoding utf8 -Width 4096 }
    catch { $errors.Add($Name+': '+$_.Exception.Message); Write-Warning $_.Exception.Message }
}
$data=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'RouteMyHide'
$exe=Join-Path $PSScriptRoot 'bin\Release\Sideys.exe'
Save-Section 'state.txt' {
    'Stage: '+$Stage
    'Local time: '+(Get-Date -Format o)
    'UTC: '+[DateTime]::UtcNow.ToString('o')
    'Windows boot: '+(Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToString('o')
    if (Test-Path -LiteralPath $exe) {'Built EXE version: '+[Diagnostics.FileVersionInfo]::GetVersionInfo($exe).FileVersion}
    $running=@(Get-Process -Name Sideys,RouteMyHide -ErrorAction SilentlyContinue)
    'Running instances: '+$running.Count
    $running | Select-Object Id,SessionId,StartTime,CPU,Handles,WorkingSet64,PrivateMemorySize64,Path | Format-List | Out-String -Width 4096
}
Save-Section 'adapters.txt' { Get-NetAdapter -IncludeHidden | Select-Object Name,InterfaceDescription,ifIndex,Status | Format-Table -AutoSize | Out-String -Width 4096 }
Save-Section 'interfaces.txt' { Get-NetIPInterface | Select-Object InterfaceAlias,InterfaceIndex,AddressFamily,ConnectionState,InterfaceMetric,Dhcp | Format-Table -AutoSize | Out-String -Width 4096 }
Save-Section 'local-addresses.txt' { Get-NetIPAddress | Select-Object InterfaceAlias,InterfaceIndex,AddressFamily,IPAddress,PrefixLength,AddressState | Format-Table -AutoSize | Out-String -Width 4096 }
Save-Section 'routes.txt' { Get-NetRoute -PolicyStore ActiveStore | Sort-Object AddressFamily,DestinationPrefix,InterfaceIndex | Select-Object AddressFamily,DestinationPrefix,NextHop,InterfaceIndex,RouteMetric,Protocol,State | Format-Table -AutoSize | Out-String -Width 4096 }
Save-Section 'startup.txt' {
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $name='RouteMyHide-'+$sid
    $service=New-Object -ComObject 'Schedule.Service'
    $service.Connect()
    $folder=$service.GetFolder('\')
    try { $task=$folder.GetTask($name) } catch { if ($_.Exception.HResult -eq -2147024894) { 'Task not registered'; return }; throw }
    'Enabled: '+$task.Enabled
    'State: '+$task.State
    'Last run: '+$task.LastRunTime
    'Last result: '+$task.LastTaskResult
    'Next run: '+$task.NextRunTime
    $task.Definition.Actions | ForEach-Object { 'Action: '+$_.Path+' '+$_.Arguments }
}
Save-Section 'dns-channel.txt' { Get-WinEvent -ListLog 'Microsoft-Windows-DNS-Client/Operational' | Select-Object LogName,IsEnabled,RecordCount,MaximumSizeInBytes | Format-List | Out-String }
foreach ($name in @('rules.json','windows-settings.json','owned-routes.json','owned-routes.json.wal')) {
    $path=Join-Path $data $name
    if(Test-Path -LiteralPath $path) { try {Copy-Item -LiteralPath $path -Destination $dir -ErrorAction Stop} catch {$errors.Add($name+': '+$_.Exception.Message)} }
    else { 'Not present: '+$name | Add-Content -LiteralPath (Join-Path $dir 'missing.txt') -Encoding utf8 }
}
Save-Section 'runtime-tail.txt' {
    if (!(Test-Path -LiteralPath $data)) { 'No application data folder'; return }
    $logs=@(Get-ChildItem -LiteralPath $data -File -Filter 'RouteMyHide-*.log*' | Where-Object {$_.Name -match '^RouteMyHide-\d{4}-\d{2}-\d{2}\.log(\.[12])?$'} | Sort-Object LastWriteTime -Descending | Select-Object -First 3)
    foreach($log in $logs) { '=== '+$log.Name+' ==='; Get-Content -LiteralPath $log.FullName -Encoding UTF8 -Tail 400 }
}
$note=Read-Host 'Optional browser / DNS / recovery observation (Enter to skip)'
@('Stage: '+$Stage; 'Manual observation: '+$note; 'Snapshot only; not an automatic PASS or FAIL. No settings, VPN or routes changed.') | Set-Content -LiteralPath (Join-Path $dir 'observation.txt') -Encoding utf8
@('Snapshot sections with errors: '+$errors.Count; $errors) | Set-Content -LiteralPath (Join-Path $dir 'capture-status.txt') -Encoding utf8
$zip=$dir+'.zip'
try { Compress-Archive -Path (Join-Path $dir '*') -DestinationPath $zip -ErrorAction Stop; Write-Host ('Report: '+$zip) }
catch { Write-Warning ('ZIP failed: '+$_.Exception.Message); Write-Host ('Report directory: '+$dir); exit 2 }
Write-Host 'Review before sharing: includes domain rules, local network addresses and runtime logs.'
if($errors.Count -gt 0){exit 2}; exit 0
