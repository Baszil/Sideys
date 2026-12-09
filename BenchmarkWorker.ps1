param([Parameter(Mandatory=$true)][string]$OutputFolder,[Parameter(Mandatory=$true)][string]$ExpectedSid,[string]$ResumeFolder,[string]$ExpectedBuildHash)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'scripts\Version.ps1')
$sourceVersion=Get-SideysVersion
$folder=[IO.Path]::GetFullPath($OutputFolder)
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=New-Object Security.Principal.WindowsPrincipal($identity)
$encoding=New-Object Text.UTF8Encoding($true)
$log=Join-Path $folder 'benchmark.txt'
$process=$null; $signal=$null; $exitCode=1; $cleanup=$false; $workerLock=$null
$dnsServicePid=0; $exeHash=$null; $profileKey=$null; $baselineReused=$false; $activeReused=$false; $activeStart=$null
$script:lastHeartbeatIssue='not yet received'
$rows=New-Object 'System.Collections.Generic.List[object]'
function Say([string]$line){Write-Host $line; [IO.File]::AppendAllText($log,$line+[Environment]::NewLine,$encoding)}
function Read-Heartbeat {
    if($null -eq $process -or $process.HasExited){throw 'Ordinary WPF process exited.'}
    $path=Join-Path $folder 'heartbeat.tsv'
    if(-not [IO.File]::Exists($path)){$script:lastHeartbeatIssue='heartbeat file not found';return $null}
    $stream=$null; $reader=$null
    try {
        $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
        $reader=New-Object IO.StreamReader($stream,[Text.Encoding]::UTF8,$true)
        $content=$reader.ReadToEnd()
        $lastNewline=$content.LastIndexOf("`n")
        if($lastNewline -lt 0){$script:lastHeartbeatIssue='no complete line';return $null}
        $lines=$content.Substring(0,$lastNewline) -split '\r?\n'
        $line=$lines | Where-Object {$_ -match '^\d{4}-' } | Select-Object -Last 1
    }catch [IO.IOException]{$script:lastHeartbeatIssue='heartbeat read: '+$_.Exception.Message;return $null}
    finally{if($reader){$reader.Dispose()}elseif($stream){$stream.Dispose()}}
    if(-not $line){$script:lastHeartbeatIssue='header only';return $null}
    $fields=$line -split "`t"
    if($fields.Count -ne 17){$script:lastHeartbeatIssue='unexpected column count: '+$fields.Count;return $null}
    try{$utc=[DateTimeOffset]::Parse($fields[0],[Globalization.CultureInfo]::InvariantCulture)}catch{$script:lastHeartbeatIssue='invalid UTC timestamp: '+$fields[0];return $null}
    if([int]$fields[1] -ne $process.Id){throw 'Heartbeat PID mismatch.'}
    if([int]$fields[6] -ne 0 -or $fields[7] -ne '0'){throw ('WPF reported a fault or shutdown: '+$line)}
    $age=([DateTimeOffset]::UtcNow-$utc).TotalSeconds
    if($age -gt 20 -or $age -lt -5){$script:lastHeartbeatIssue=('heartbeat age {0:F1} s' -f $age);return $null}
    $script:lastHeartbeatIssue='state='+$fields[2]+' cycles='+$fields[3]+' owned='+$fields[4]
    return [pscustomobject]@{State=$fields[2];Cycles=[int]$fields[3];Owned=[int]$fields[4];Direct=[int]$fields[5];DnsReads=[int]$fields[8];DnsSkips=[int]$fields[9];DnsMode=$fields[10];EtwMode=$fields[11];EtwEvents=[int]$fields[12];EtwChanges=[int]$fields[13];EtwDuplicates=[int]$fields[14];EtwUnknown=[int]$fields[15];EtwStatistics=$fields[16]}
}
function Wait-State([string]$state,[int]$limit,[switch]$Measuring){
    $clock=[Diagnostics.Stopwatch]::StartNew();$last=-10
    do {
        $heartbeat=Read-Heartbeat
        if($Measuring -and $heartbeat -and $heartbeat.State -ne $state){throw ('State changed during '+$state+' measurement: '+$script:lastHeartbeatIssue)}
        if($heartbeat -and $heartbeat.State -eq $state){
            if(($state -eq 'OFF' -and $heartbeat.Owned -eq 0 -and $heartbeat.Cycles -eq 0) -or ($state -eq 'ON' -and $heartbeat.Owned -gt 0 -and $heartbeat.Direct -gt 0 -and $heartbeat.Cycles -ge 2)){return $heartbeat}
        }
        if($clock.Elapsed.TotalSeconds-$last -ge 10){$last=$clock.Elapsed.TotalSeconds;Say ('Waiting for '+$state+' | '+[int]$last+' s | '+$script:lastHeartbeatIssue)}
        Start-Sleep -Milliseconds 500
    }while($clock.Elapsed.TotalSeconds -lt $limit)
    throw ('No confirmed fresh WPF state: '+$state+' | '+$script:lastHeartbeatIssue)
}
function Close-Previous {
    $existing=@(Get-Process -Name Sideys,RouteMyHide -ErrorAction SilentlyContinue)
    if($existing.Count -eq 0){return}
    $session=(Get-Process -Id $PID).SessionId
    foreach($old in $existing){if($old.SessionId -ne $session){throw 'RouteMyHide is running in another Windows session; cannot safely close it.'}}
    Say 'Closing existing RouteMyHide normally before CPU measurement.'
    $oldSignal=$null
    try{
        try{$oldSignal=[Threading.EventWaitHandle]::OpenExisting('Local\RouteMyHide.Shutdown');[void]$oldSignal.Set()}catch [Threading.WaitHandleCannotBeOpenedException]{}
        foreach($old in $existing){
            if(-not $old.HasExited){[void]$old.CloseMainWindow();if(-not $old.WaitForExit(90000)){throw 'Existing RouteMyHide did not close normally. No force-kill.'}}
        }
    }finally{if($oldSignal){$oldSignal.Dispose()};foreach($old in $existing){$old.Dispose()}}
}
function Wmi-Snapshot {
    $values=@{};$complete=$true
    foreach($provider in @(Get-Process -Name WmiPrvSE -ErrorAction SilentlyContinue)){
        try{if($null -eq $provider.CPU){throw 'CPU unavailable'};$values[([string]$provider.Id+'|'+$provider.StartTime.Ticks)]=[double]$provider.CPU}catch{$complete=$false}finally{$provider.Dispose()}
    }
    return [pscustomobject]@{Values=$values;Complete=$complete}
}
function Profile-Key {
    $data=Join-Path $env:LOCALAPPDATA 'RouteMyHide'
    $parts=@()
    foreach($path in @((Join-Path $data 'rules.json'),(Join-Path $data 'windows-settings.json'),(Join-Path $PSScriptRoot 'catalog.json'))){
        $parts+=if(Test-Path -LiteralPath $path -PathType Leaf){(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash}else{'missing'}
    }
    return ($parts -join '|')
}
function Save-Phase([string]$phase,$value){
    $path=Join-Path $folder ('phase-'+$phase+'.json')
    $csv=Join-Path $folder ('phase-'+$phase+'.csv')
    $rows | Where-Object {$_.Phase -eq $phase} | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
    $checkpoint=[pscustomobject]@{Version=$sourceVersion.FileVersion;ExeHash=$exeHash;ProfileKey=$profileKey;TimeUtc=[DateTime]::UtcNow.ToString('o');CsvHash=(Get-FileHash -LiteralPath $csv -Algorithm SHA256).Hash;Result=$value}
    $checkpoint | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath ($path+'.tmp') -Encoding UTF8
    Move-Item -LiteralPath ($path+'.tmp') -Destination $path -Force
}
function Restore-Phase([string]$phase){
    if(-not $ResumeFolder){return $null}
    $path=Join-Path $ResumeFolder ('phase-'+$phase+'.json');$csv=Join-Path $ResumeFolder ('phase-'+$phase+'.csv')
    if(-not (Test-Path -LiteralPath $path) -or -not (Test-Path -LiteralPath $csv)){return $null}
    try{
        $saved=Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
        if($saved.Version -ne $sourceVersion.FileVersion -or $saved.ExeHash -ne $exeHash -or $saved.ProfileKey -ne $profileKey -or $saved.CsvHash -ne (Get-FileHash -LiteralPath $csv -Algorithm SHA256).Hash){throw 'checkpoint identity mismatch'}
        $minimum=if($phase -eq 'OFF'){45}else{120}
        if($saved.Result.Phase -ne $phase -or $saved.Result.Seconds -lt $minimum -or $null -eq $saved.Result.OneCorePercent -or [double]$saved.Result.OneCorePercent -lt 0){throw 'checkpoint duration/state invalid'}
        if($phase -eq 'ON' -and ($saved.Result.MinOwned -le 0 -or $saved.Result.RefreshCycles -lt 5)){throw 'checkpoint active routes invalid'}
        Copy-Item -LiteralPath $path -Destination $folder;Copy-Item -LiteralPath $csv -Destination $folder
        Say ('RESUME: completed '+$phase+' measurement reused from '+$ResumeFolder+' | UTC '+$saved.TimeUtc)
        return $saved.Result
    }catch{Say ('Checkpoint '+$phase+' not reusable: '+$_.Exception.Message);return $null}
}
function Dns-ServiceSnapshot {
    if($dnsServicePid -le 0){return $null}
    $provider=$null
    try{$provider=Get-Process -Id $dnsServicePid -ErrorAction Stop;if($null -eq $provider.CPU){return $null};return [pscustomobject]@{Key=([string]$provider.Id+'|'+$provider.StartTime.Ticks);Cpu=[double]$provider.CPU}}
    catch{return $null}finally{if($provider){$provider.Dispose()}}
}
function Measure-Phase([string]$phase,[int]$duration){
    $clock=[Diagnostics.Stopwatch]::StartNew();$first=$null;$previous=$null;$previousWmi=$null;$wmiSeconds=0.0;$wmiWall=0.0
    $previousDns=$null;$dnsSeconds=0.0;$dnsWall=0.0;$etwLiveSamples=0;$directSamples=0;$sampleCount=0;
    $minOwned=[int]::MaxValue;$lastCycles=-1;$firstCycles=-1;$lastProgress=0.0
    do {
        $heartbeat=Wait-State $phase 30 -Measuring
        if($phase -eq 'ON'){
            if($heartbeat.Owned -le 0 -or $heartbeat.Direct -le 0){throw 'Active route count is zero; CPU measurement is invalid.'}
            if($lastCycles -ne $heartbeat.Cycles){$lastProgress=$clock.Elapsed.TotalSeconds}
            if($clock.Elapsed.TotalSeconds-$lastProgress -gt 35){throw 'No successful route refresh for 35 seconds during active measurement.'}
        }elseif($heartbeat.Owned -ne 0 -or $heartbeat.Cycles -ne 0){throw 'Baseline is not idle with bypass OFF.'}
        if($firstCycles -lt 0){$firstCycles=$heartbeat.Cycles};$lastCycles=$heartbeat.Cycles;$minOwned=[Math]::Min($minOwned,$heartbeat.Owned)
        $current=Get-Process -Id $process.Id -ErrorAction Stop
        if($current.StartTime -ne $process.StartTime -or $null -eq $current.CPU){throw 'CPU counter or process identity invalid.'}
        $elapsed=$clock.Elapsed.TotalSeconds;$cpu=[double]$current.CPU;$working=$current.WorkingSet64;$private=$current.PrivateMemorySize64;$current.Dispose();$wmi=Wmi-Snapshot;$dns=Dns-ServiceSnapshot
        $sampleCount++;if($heartbeat.EtwMode -eq "live"){$etwLiveSamples++};if($heartbeat.DnsMode -eq "dnsapi incremental"){$directSamples++}
        $core=$null;$wmiCore=$null;$dnsCore=$null
        if($previous){
            $dt=$elapsed-$previous.ElapsedSeconds;$core=100*($cpu-$previous.CpuSeconds)/$dt
            if($wmi.Complete -and $previousWmi.Complete -and $wmi.Values.Count -eq $previousWmi.Values.Count){
                $valid=$true;$delta=0.0
                foreach($key in $wmi.Values.Keys){if(-not $previousWmi.Values.ContainsKey($key) -or $wmi.Values[$key] -lt $previousWmi.Values[$key]){$valid=$false;break};$delta+=$wmi.Values[$key]-$previousWmi.Values[$key]}
                if($valid){$wmiCore=100*$delta/$dt;$wmiSeconds+=$delta;$wmiWall+=$dt}
            }
            if($dns -and $previousDns -and $dns.Key -eq $previousDns.Key -and $dns.Cpu -ge $previousDns.Cpu){$delta=$dns.Cpu-$previousDns.Cpu;$dnsCore=100*$delta/$dt;$dnsSeconds+=$delta;$dnsWall+=$dt}
        }
        $row=[pscustomobject]@{Phase=$phase;ElapsedSeconds=$elapsed;CpuSeconds=$cpu;OneCorePercent=$core;AllCoresPercent=if($null -ne $core){$core/[Environment]::ProcessorCount}else{$null};WmiOneCorePercent=$wmiCore;Owned=$heartbeat.Owned;Direct=$heartbeat.Direct;Cycles=$heartbeat.Cycles;DnsReads=$heartbeat.DnsReads;DnsSkips=$heartbeat.DnsSkips;DnsMode=$heartbeat.DnsMode;EtwMode=$heartbeat.EtwMode;EtwEvents=$heartbeat.EtwEvents;EtwChanges=$heartbeat.EtwChanges;EtwDuplicates=$heartbeat.EtwDuplicates;EtwUnknown=$heartbeat.EtwUnknown;EtwStatistics=$heartbeat.EtwStatistics;DnsServiceOneCorePercent=$dnsCore;WorkingMiB=($working/1MB);PrivateMiB=($private/1MB)}
        $rows.Add($row)
        if(-not $first){$first=$row}else{Say ('{0} {1:F0}/{2} s | CPU {3:F3}% one core | routes {4} | cycles {5}' -f $phase,$elapsed,$duration,$core,$heartbeat.Owned,$heartbeat.Cycles)}
        $previous=$row;$previousWmi=$wmi;$previousDns=$dns
        $measured=$elapsed-$first.ElapsedSeconds
        if($measured -lt $duration){Start-Sleep -Milliseconds ([int](1000*[Math]::Min(10,[Math]::Max(0.1,$duration-$measured))))}
    }while($measured -lt $duration)
    $wall=$previous.ElapsedSeconds-$first.ElapsedSeconds
    if($wall -lt $duration -or ($phase -eq 'ON' -and $lastCycles-$firstCycles -lt 5)){throw 'Insufficient measurement duration or completed refresh cycles.'}
    $mean=100*($previous.CpuSeconds-$first.CpuSeconds)/$wall
    return [pscustomobject]@{Phase=$phase;Seconds=$wall;OneCorePercent=$mean;AllCoresPercent=$mean/[Environment]::ProcessorCount;WmiOneCorePercent=if($wmiWall -gt 0){100*$wmiSeconds/$wmiWall}else{$null};WmiCoverageSeconds=$wmiWall;MinOwned=$minOwned;RefreshCycles=$lastCycles-$firstCycles;DnsReads=$previous.DnsReads-$first.DnsReads;DnsSkips=$previous.DnsSkips-$first.DnsSkips;DnsMode=$previous.DnsMode;EtwMode=$previous.EtwMode;EtwEvents=$previous.EtwEvents-$first.EtwEvents;EtwChanges=$previous.EtwChanges-$first.EtwChanges;EtwDuplicates=$previous.EtwDuplicates-$first.EtwDuplicates;EtwUnknown=$previous.EtwUnknown-$first.EtwUnknown;EtwStatistics=$previous.EtwStatistics;EtwLiveSamples=$etwLiveSamples;DirectSamples=$directSamples;SampleCount=$sampleCount;DnsServiceOneCorePercent=if($dnsWall -gt 0){100*$dnsSeconds/$dnsWall}else{$null};DnsServiceCoverageSeconds=$dnsWall}
}
try {
    if($identity.User.Value -ne $ExpectedSid){throw 'UAC used a different user account; ordinary settings cannot be verified.'}
    if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Benchmark worker must be elevated.'}
    $workerLock=[IO.File]::Open((Join-Path $PSScriptRoot 'TestReports\RC6-cpu-worker.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    Close-Previous
    if(@(Get-Process -Name Sideys,RouteMyHide -ErrorAction SilentlyContinue).Count -ne 0){throw 'Previous RouteMyHide still running. No second instance will be launched.'}
    $exe=Join-Path $PSScriptRoot 'bin\Release\Sideys.exe'
    $version=[Diagnostics.FileVersionInfo]::GetVersionInfo($exe).FileVersion
    if($version -ne $sourceVersion.FileVersion){throw ('Wrong EXE version: '+$version)}
    $exeHash=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    if($ExpectedBuildHash -and $exeHash -ne $ExpectedBuildHash){throw 'Benchmark executable hash differs from verified build.'}
    try{
        $serviceText=(& "$env:SystemRoot\System32\sc.exe" queryex Dnscache 2>&1 | Out-String)
        if($serviceText -match '(?im)^\s*PID\s*:\s*(\d+)'){$dnsServicePid=[int]$Matches[1]}
    }catch{Say ('DNS service PID unavailable: '+$_.Exception.Message)}
    if($dnsServicePid -le 0){
        try{$dnsServicePid=[int](Get-CimInstance -ClassName Win32_Service -Filter "Name='Dnscache'" -ErrorAction Stop).ProcessId}catch{Say ('DNS Client CIM lookup failed: '+$_.Exception.Message)}
    }
    Say ('DNS Client host PID: '+$dnsServicePid+' (may include other services)')
    [IO.File]::WriteAllText((Join-Path $folder 'heartbeat.tsv'),"utc`tpid`tstate`tcycles`towned`tdirect`tfaults`tclosing`tdns_reads`tdns_skips`tdns_mode`tetw_mode`tetw_events`tetw_changes`tetw_duplicates`tetw_unknown`tetw_statistics`r`n",$encoding)
    Say 'Starting ordinary WPF window (bypass OFF). VPN and user profiles unchanged.'
    $process=Start-Process -FilePath $exe -WorkingDirectory (Split-Path -Parent $exe) -ArgumentList @('--cpu-benchmark',('"'+$folder+'"')) -PassThru
    [void](Wait-State 'OFF' 60)
    Say 'OFF confirmed. Do not interact with the benchmark window; automatic ON follows baseline.'
    $profileKey=Profile-Key
    $baseline=Restore-Phase 'OFF'
    $baselineReused=$null -ne $baseline
    if(-not $baselineReused){
        Start-Sleep -Seconds 10
        [void](Wait-State 'OFF' 30)
        $baseline=Measure-Phase 'OFF' 45
        if((Profile-Key) -ne $profileKey){throw 'User rules or settings changed during baseline.'}
        Save-Phase 'OFF' $baseline
    }
    $active=Restore-Phase 'ON'
    $activeReused=$null -ne $active
    if(-not $activeReused){
        Say 'Enabling bypass automatically using saved approved adapter and rules.'
        $activeStart=[Diagnostics.Stopwatch]::StartNew();$process.Refresh();$enableCpu=[double]$process.TotalProcessorTime.TotalSeconds
        [IO.File]::WriteAllText((Join-Path $folder 'enable.flag'),'enable')
        [void](Wait-State 'ON' 90)
        Say 'Warmup 30 seconds; active CPU measurement begins automatically.'
        Start-Sleep -Seconds 30
        [void](Wait-State 'ON' 20)
        $process.Refresh();$warmupSeconds=$activeStart.Elapsed.TotalSeconds;$warmupCpu=100*($process.TotalProcessorTime.TotalSeconds-$enableCpu)/$warmupSeconds
        $active=Measure-Phase 'ON' 120
        $process.Refresh();$wholeSeconds=$activeStart.Elapsed.TotalSeconds;$wholeCpu=100*($process.TotalProcessorTime.TotalSeconds-$enableCpu)/$wholeSeconds
        $active | Add-Member -NotePropertyName WarmupSeconds -NotePropertyValue $warmupSeconds
        $active | Add-Member -NotePropertyName WarmupOneCorePercent -NotePropertyValue $warmupCpu
        $active | Add-Member -NotePropertyName EnableToEndSeconds -NotePropertyValue $wholeSeconds
        $active | Add-Member -NotePropertyName EnableToEndOneCorePercent -NotePropertyValue $wholeCpu
        if((Profile-Key) -ne $profileKey){throw 'User rules or settings changed during active measurement.'}
        Save-Phase 'ON' $active
    }
    $goal=$active.OneCorePercent -lt 1.0 -and $active.EnableToEndOneCorePercent -lt 1.0
    $wmiDelta=$null
    if($null -ne $baseline.WmiOneCorePercent -and $null -ne $active.WmiOneCorePercent -and $baseline.WmiCoverageSeconds -ge 0.8*$baseline.Seconds -and $active.WmiCoverageSeconds -ge 0.8*$active.Seconds){$wmiDelta=$active.WmiOneCorePercent-$baseline.WmiOneCorePercent}
    $dnsDelta=$null
    if($null -ne $baseline.DnsServiceOneCorePercent -and $null -ne $active.DnsServiceOneCorePercent -and $baseline.DnsServiceCoverageSeconds -ge 0.8*$baseline.Seconds -and $active.DnsServiceCoverageSeconds -ge 0.8*$active.Seconds){$dnsDelta=$active.DnsServiceOneCorePercent-$baseline.DnsServiceOneCorePercent}
    $etwVerified=$active.EtwMode -eq 'live' -and $active.EtwLiveSamples -eq $active.SampleCount -and $active.EtwUnknown -eq 0
    $directVerified=$active.DnsMode -eq 'dnsapi incremental' -and $active.DnsReads -gt 0 -and $etwVerified -and $active.DirectSamples -eq $active.SampleCount -and $active.EtwStatistics -match 'audits=[1-9]\d*'
    $indicativeCombined=$null
    if($null -ne $wmiDelta -and $null -ne $dnsDelta){$indicativeCombined=[double]$active.OneCorePercent+[Math]::Max([double]0,[double]$wmiDelta)+[Math]::Max([double]0,[double]$dnsDelta)}
    $etwProcesses=@()
    foreach($pidMatch in [regex]::Matches([string]$active.EtwStatistics,'(?:=|,)(\d+):(\d+)')){
        $eventPid=[int]$pidMatch.Groups[1].Value;$eventProcess=$null;$eventName='unavailable/exited'
        try{$eventProcess=Get-Process -Id $eventPid -ErrorAction Stop;$eventName=$eventProcess.ProcessName}catch{}finally{if($eventProcess){$eventProcess.Dispose()}}
        $etwProcesses+=[pscustomobject]@{Pid=$eventPid;Count=[int]$pidMatch.Groups[2].Value;ProcessNameAtReport=$eventName}
    }
    $summary=[pscustomobject]@{EtwTopProcesses=$etwProcesses;Version=$version;ExeHash=$exeHash;Pid=$process.Id;LogicalProcessors=[Environment]::ProcessorCount;Baseline=$baseline;Active=$active;BaselineReused=$baselineReused;ActiveReused=$activeReused;TargetOneCorePercent=1.0;TargetMet=$goal;EtwVerified=$etwVerified;DirectReaderVerified=$directVerified;WmiDeltaOneCorePercent=$wmiDelta;DnsServiceDeltaOneCorePercent=$dnsDelta;IndicativeCombinedOneCorePercent=$indicativeCombined;Attribution='All WmiPrvSE and DNS Client host (possibly shared); comparison is indicative only, especially across resumed runs.'}
    $summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $folder 'summary.json') -Encoding UTF8
    Say ('RESULT: active CPU {0:F3}% one logical core | both active and enable-to-end <1%: {1}' -f $active.OneCorePercent,$goal)
    Say ('ETW changes='+$active.EtwChanges+' duplicates='+$active.EtwDuplicates+' unknown='+$active.EtwUnknown+' | '+$active.EtwStatistics)
    Say ('Incremental DNSAPI verified during active measurement: '+$directVerified+' | reader '+$active.DnsMode+' | ETW events '+$active.EtwEvents)
    if($null -ne $indicativeCombined){Say ('Indicative combined active CPU (app + positive system deltas): {0:F3}% one core' -f $indicativeCombined)}else{Say 'Combined CPU unavailable: insufficient system counter coverage.'}
    Say ('Enable through end: {0:F3}% one core | {1:F1}s (includes warmup)' -f $active.EnableToEndOneCorePercent,$active.EnableToEndSeconds)
    if(-not $goal){$exitCode=3}elseif(-not $directVerified){$exitCode=2}else{$exitCode=0}
}catch{Say ('ERROR: '+$_.Exception.Message);$exitCode=1}
finally{
    if($process){
        try{
            if(-not $process.HasExited){
                try{$signal=[Threading.EventWaitHandle]::OpenExisting('Local\RouteMyHide.Shutdown');[void]$signal.Set()}catch [Threading.WaitHandleCannotBeOpenedException]{[void]$process.CloseMainWindow()}
                if(-not $process.WaitForExit(90000)){throw 'Ordinary WPF process did not close; no force-kill. Route cleanup is not confirmed.'}
            }
            $process.Refresh()
            if($process.ExitCode -ne 0){throw ('WPF exit code '+$process.ExitCode)}
            $ledger=Join-Path $env:LOCALAPPDATA 'RouteMyHide\owned-routes.json'
            if(Test-Path -LiteralPath ($ledger+'.wal')){throw 'Owned routes WAL remains; cleanup not finalized.'}
            if([IO.File]::Exists($ledger) -and [IO.File]::ReadAllText($ledger).Trim() -ne '[]'){throw 'Owned routes ledger is not empty.'}
            $cleanup=$true;Say 'Ordinary WPF process closed; owned route ledger empty.'
            [IO.File]::WriteAllText((Join-Path $folder 'cleanup-ok.txt'),'ok')
        }catch{Say ('CLEANUP ERROR: '+$_.Exception.Message);$exitCode=1}
        finally{if($signal){$signal.Dispose()};$process.Dispose()}
    }
    try{$phaseCsv=@('OFF','ON') | ForEach-Object {Join-Path $folder ('phase-'+$_+'.csv')} | Where-Object {Test-Path -LiteralPath $_}
        if($phaseCsv){$phaseCsv | ForEach-Object {Import-Csv -LiteralPath $_} | Export-Csv -LiteralPath (Join-Path $folder 'cpu.csv') -NoTypeInformation -Encoding UTF8}
        if($rows.Count -gt 0){$rows | Export-Csv -LiteralPath (Join-Path $folder 'current-attempt.csv') -NoTypeInformation -Encoding UTF8}}catch{Say ('CSV ERROR: '+$_.Exception.Message);$exitCode=1}
    try{
        $data=Join-Path $env:LOCALAPPDATA 'RouteMyHide'
        $latest=Get-ChildItem -LiteralPath $data -Filter 'RouteMyHide-*.log' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if($latest){Get-Content -LiteralPath $latest.FullName -Encoding UTF8 -Tail 220 | Set-Content -LiteralPath (Join-Path $folder 'runtime-tail.txt') -Encoding UTF8}
    }catch{Say ('WARN runtime log: '+$_.Exception.Message)}
    try{[IO.File]::WriteAllText((Join-Path $folder 'worker-exit.txt'),[string]$exitCode)}finally{if($workerLock){$workerLock.Dispose()}}
}
exit $exitCode
