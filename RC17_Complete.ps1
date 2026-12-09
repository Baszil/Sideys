# Windows PowerShell 5.1. Single UAC, focused RC17 regression, ordinary CPU, cleanup and report.
param([switch]$Fresh,[switch]$ElevatedRun,[string]$RunRoot,[string]$ExpectedSid)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'scripts\Version.ps1')
$sourceVersion=Get-SideysVersion
Set-Location -LiteralPath $PSScriptRoot
$reports=Join-Path $PSScriptRoot 'TestReports'
[void][IO.Directory]::CreateDirectory($reports)
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=New-Object Security.Principal.WindowsPrincipal($identity)
$elevated=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(-not $elevated -and -not $ElevatedRun){
    $launchRoot=Join-Path $reports ('RC17-Complete-'+(Get-Date -Format 'yyyyMMdd-HHmmssfff'))
    [void][IO.Directory]::CreateDirectory($launchRoot)
    $launchArgs=@('-NoProfile','-ExecutionPolicy','Bypass','-File',('"'+$PSCommandPath+'"'),'-ElevatedRun','-RunRoot',('"'+$launchRoot+'"'),'-ExpectedSid',$identity.User.Value)
    if($Fresh){$launchArgs+='-Fresh'}
    $coordinator=$null;$launchCode=1
    try{
        Write-Host ('Sideys '+$sourceVersion.Version+': confirm ONE Windows UAC prompt. No browser tests or WPR.')
        $coordinator=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $launchArgs -Verb RunAs -PassThru
        $coordinator.WaitForExit();$coordinator.Refresh();$launchCode=$coordinator.ExitCode
    }catch{Write-Host ('LAUNCH ERROR: '+$_.Exception.Message);[IO.File]::WriteAllText((Join-Path $launchRoot 'launch-error.txt'),$_.Exception.ToString())}
    finally{if($coordinator){$coordinator.Dispose()}}
    if(Test-Path -LiteralPath ($launchRoot+'.zip')){Write-Host ('REPORT ZIP: '+$launchRoot+'.zip')}
    else{Write-Host ('Report folder: '+$launchRoot);try{Compress-Archive -Path (Join-Path $launchRoot '*') -DestinationPath ($launchRoot+'.zip') -ErrorAction Stop}catch{Write-Host ('ZIP ERROR: '+$_.Exception.Message)}}
    exit $launchCode
}
if(-not $elevated){throw 'Elevated coordinator is not elevated.'}
if($ElevatedRun){
    if($identity.User.Value -ne $ExpectedSid){throw 'UAC used a different Windows account; no tests started.'}
    if(-not $RunRoot){throw 'Run root missing.'}
    $root=[IO.Path]::GetFullPath($RunRoot)
    if([IO.Path]::GetDirectoryName($root) -ne [IO.Path]::GetFullPath($reports) -or [IO.Path]::GetFileName($root) -notmatch '^RC17-Complete-\d{8}-\d{9}$'){throw 'Invalid run root.'}
}else{$root=Join-Path $reports ('RC17-Complete-'+(Get-Date -Format 'yyyyMMdd-HHmmssfff'))}
$functional=Join-Path $root 'functional';$cpu=Join-Path $root 'cpu'
[void][IO.Directory]::CreateDirectory($functional);[void][IO.Directory]::CreateDirectory($cpu)
$encoding=New-Object Text.UTF8Encoding($true)
$summary=Join-Path $root 'COMPLETE.txt';$result=1;$functionalCode=$null;$cpuCode=$null;$runLock=$null;$resumeCpu=$null;$buildHash=$null;$previous=$null
function Say([string]$line){Write-Host $line;[IO.File]::AppendAllText($summary,$line+[Environment]::NewLine,$encoding)}
function Source-Fingerprint {
    $files=@(Get-ChildItem -LiteralPath $PSScriptRoot -File | Where-Object {$_.Extension -in @('.cs','.xaml','.csproj','.sln','.config','.manifest','.json','.ps1','.cmd','.ico','.png','.sha256')})
    foreach($sub in @('Core','Windows','scripts')){$files+=@(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot $sub) -Recurse -File)}
    $lines=foreach($file in ($files | Sort-Object FullName)){$file.FullName.Substring($PSScriptRoot.Length).TrimStart('\')+'|'+(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash}
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($lines -join "`n"))))).Replace('-','')}finally{$sha.Dispose()}
}
function User-Fingerprint {
    $data=Join-Path $env:LOCALAPPDATA 'RouteMyHide'
    $parts=foreach($name in @('rules.json','windows-settings.json')){$path=Join-Path $data $name;if(Test-Path -LiteralPath $path){(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash}else{'missing'}}
    return ($parts -join '|')
}
function Invoke-Watched([string]$file,[string[]]$arguments,[string]$log,[int]$limitSeconds){
    $worker=Start-Process -FilePath $file -ArgumentList $arguments -PassThru
    $clock=[Diagnostics.Stopwatch]::StartNew();$shown=0;$lastNotice=-10
    try{
        do{
            if(Test-Path -LiteralPath $log){
                try{$lines=@(Get-Content -LiteralPath $log -Encoding UTF8 -ErrorAction Stop);for($i=$shown;$i -lt $lines.Count;$i++){Write-Host $lines[$i]};$shown=$lines.Count}catch{}
            }
            if($worker.HasExited){break}
            if($clock.Elapsed.TotalSeconds-$lastNotice -ge 10){$lastNotice=$clock.Elapsed.TotalSeconds;Write-Host ('[WORKER] {0:N0} s | {1}' -f $lastNotice,(Split-Path -Leaf $log))}
            Start-Sleep -Milliseconds 500
        }while($clock.Elapsed.TotalSeconds -lt $limitSeconds)
        if(-not $worker.HasExited){throw ('Worker timeout; not force-killed. Do not start a second run until cleanup confirmed: '+$log)}
        $worker.WaitForExit();$worker.Refresh();$code=$worker.ExitCode
        if(Test-Path -LiteralPath $log){$lines=@(Get-Content -LiteralPath $log -Encoding UTF8);for($i=$shown;$i -lt $lines.Count;$i++){Write-Host $lines[$i]}}
        return $code
    }finally{$worker.Dispose()}
}
function Invoke-Build([bool]$closeOnly){
    $argsBuild=@('-NoProfile','-ExecutionPolicy','Bypass','-File',('"'+(Join-Path $PSScriptRoot 'TestBuild.ps1')+'"'),'-ReportFolder',('"'+$functional+'"'))
    if($closeOnly){$argsBuild+='-CloseOnly'}
    $marker=Join-Path $functional 'build-exit.txt';if(Test-Path -LiteralPath $marker){Remove-Item -LiteralPath $marker -Force}
    $code=Invoke-Watched (Join-Path $PSHOME 'powershell.exe') $argsBuild (Join-Path $functional 'build.txt') 240
    if($code -ne 0 -or -not (Test-Path -LiteralPath $marker) -or [IO.File]::ReadAllText($marker).Trim() -ne '0'){throw 'Build/close worker failed; see build.txt.'}
}
function Invoke-CpuWorker([string]$destination,[string]$resumeFrom){
    [void][IO.Directory]::CreateDirectory($destination)
    $argsWorker=@('-NoProfile','-ExecutionPolicy','Bypass','-File',('"'+(Join-Path $PSScriptRoot 'BenchmarkWorker.ps1')+'"'),'-OutputFolder',('"'+$destination+'"'),'-ExpectedSid',$identity.User.Value,'-ExpectedBuildHash',$buildHash)
    if($resumeFrom){$argsWorker+=@('-ResumeFolder',('"'+$resumeFrom+'"'))}
    $code=Invoke-Watched (Join-Path $PSHOME 'powershell.exe') $argsWorker (Join-Path $destination 'benchmark.txt') 720
    $marker=Join-Path $destination 'worker-exit.txt'
    if(-not (Test-Path -LiteralPath $marker) -or [int][IO.File]::ReadAllText($marker) -ne $code){throw 'CPU worker exit marker missing or inconsistent.'}
    return $code
}
try{
    $runLock=[IO.File]::Open((Join-Path $reports 'RC6-complete.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $probe=[IO.File]::Open((Join-Path $reports 'RC6-cpu-worker.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None);$probe.Dispose()
    Say ('Sideys '+$sourceVersion.Version+' | one UAC | focused regression + ordinary WPF CPU benchmark.')
    Say 'VPN unchanged. No WPR, no repeated browser tests, no manual bypass toggle. At finish bypass is OFF.'
    Say 'RC16 ordinary reference: OFF .103%; ON .768%; enable-to-end 1.064% one logical core. RC15 enable-to-end 1.422%.'
    $sourceHash=Source-Fingerprint;$profileHash=User-Fingerprint
    [IO.File]::WriteAllText((Join-Path $root 'source.sha256'),$sourceHash)
    [IO.File]::WriteAllText((Join-Path $root 'profile.sha256'),$profileHash)
    $exe=Join-Path $PSScriptRoot 'bin\Release\Sideys.exe'
    if(-not $Fresh -and (Test-Path -LiteralPath $exe) -and [Diagnostics.FileVersionInfo]::GetVersionInfo($exe).FileVersion -eq $sourceVersion.FileVersion){
        $currentHash=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        $previous=Get-ChildItem -LiteralPath $reports -Directory -Filter 'RC17-Complete-*' | Where-Object {
            $candidateSource=Join-Path $_.FullName 'source.sha256';$candidateBuild=Join-Path $_.FullName 'functional\build.sha256'
            $_.FullName -ne $root -and (Test-Path -LiteralPath $candidateSource) -and (Test-Path -LiteralPath $candidateBuild) -and [IO.File]::ReadAllText($candidateSource).Trim() -eq $sourceHash -and [IO.File]::ReadAllText($candidateBuild).Trim() -eq $currentHash
        } | Sort-Object Name -Descending | Select-Object -First 1
    }
    Say ('[1/3] Close previous Sideys normally; verify or build '+$sourceVersion.Version+'.')
    if($previous){
        $buildHash=$currentHash;Say ('RESUME: exact build retained from '+$previous.FullName)
        $oldBuildLog=Join-Path $previous.FullName 'functional\build.txt';if(Test-Path -LiteralPath $oldBuildLog){Copy-Item -LiteralPath $oldBuildLog -Destination $functional}
        Invoke-Build $true
    }else{
        Invoke-Build $true
        Invoke-Build $false
    }
    if([Diagnostics.FileVersionInfo]::GetVersionInfo($exe).FileVersion -ne $sourceVersion.FileVersion){throw 'Wrong executable version.'}
    $verifiedHash=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    if($buildHash -and $verifiedHash -ne $buildHash){throw 'Resume executable changed during close.'}
    $buildHash=$verifiedHash;[IO.File]::WriteAllText((Join-Path $functional 'build.sha256'),$buildHash);Say ('EXE SHA256: '+$buildHash)
    if((Source-Fingerprint) -ne $sourceHash){throw 'Source changed during build.'}
    if((User-Fingerprint) -ne $profileHash){throw 'User rules or settings changed during close/build.'}
    # Only same-source, same-binary and same-profile successful stages may be resumed.
    if($previous){
        $oldProfile=Join-Path $previous.FullName 'profile.sha256';$oldFunctional=Join-Path $previous.FullName 'functional'
        $oldMarker=Join-Path $oldFunctional 'targeted-exit.txt';$oldEngine=Join-Path $oldFunctional 'engine.txt'
        if((Test-Path -LiteralPath $oldProfile) -and [IO.File]::ReadAllText($oldProfile).Trim() -eq $profileHash -and (Test-Path -LiteralPath $oldMarker) -and (Test-Path -LiteralPath $oldEngine)){
            $candidateCode=[IO.File]::ReadAllText($oldMarker).Trim();$engineText=[IO.File]::ReadAllText($oldEngine)
            if($candidateCode -in @('0','2') -and $engineText -match '(?m)^TOTAL: OK=\d+ FAIL=0 ' -and $engineText -match '\[OK\] Final cleanup: owned routes removed'){
                $functionalCode=[int]$candidateCode;Copy-Item -LiteralPath $oldMarker,$oldEngine -Destination $functional
                Say ('[2/3] RESUME: focused regression retained from '+$previous.FullName)
                $oldCpu=Join-Path $previous.FullName 'cpu'
                # Reuse CPU phase data only from an attempt whose ordinary process cleanup was confirmed.
                if(Test-Path -LiteralPath (Join-Path $oldCpu 'cleanup-ok.txt')){$resumeCpu=$oldCpu}
                elseif(Test-Path -LiteralPath (Join-Path $previous.FullName 'cpu-attempt-1\cleanup-ok.txt')){$resumeCpu=Join-Path $previous.FullName 'cpu-attempt-1'}
            }
        }
    }
    if($null -eq $functionalCode){
        Say '[2/3] RC17 changes only: initial seed ordering, WMI projection, affected bootstrap and host index regression.'
        $argsEngine=@('--test-rc17',('"'+$functional+'"'),$identity.User.Value)
        $functionalCode=Invoke-Watched $exe $argsEngine (Join-Path $functional 'engine.txt') 240
        [IO.File]::WriteAllText((Join-Path $functional 'targeted-exit.txt'),[string]$functionalCode)
    }
    Say ('Targeted regression exit: '+$functionalCode+' (0=pass, 2=partial/skip, 1=fail)')
    $engineEvidence=Join-Path $functional 'engine.txt'
    if($functionalCode -notin @(0,2) -or -not (Test-Path -LiteralPath $engineEvidence)){throw 'Targeted regression failed; no CPU measurement.'}
    $evidence=[IO.File]::ReadAllText($engineEvidence)
    if($evidence -notmatch '(?m)^TOTAL: OK=\d+ FAIL=0 ' -or $evidence -notmatch '\[OK\] Final cleanup: owned routes removed'){throw 'Targeted regression/cleanup marker missing.'}
    if((Source-Fingerprint) -ne $sourceHash -or (User-Fingerprint) -ne $profileHash -or (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $buildHash){throw 'Inputs changed after regression.'}
    Say '[3/3] Ordinary CPU: OFF 45s; automatic ON, warmup 30s + ON 120s. Do not click the window.'
    $cpuCode=Invoke-CpuWorker $cpu $resumeCpu
    if($cpuCode -eq 1 -and (Test-Path -LiteralPath (Join-Path $cpu 'cleanup-ok.txt'))){
        Say 'CPU stage failed with cleanup confirmed. Retry only missing CPU phases once; no regression rerun.'
        $attempt=Join-Path $root 'cpu-attempt-1';Move-Item -LiteralPath $cpu -Destination $attempt
        if($resumeCpu){foreach($phase in @('OFF','ON')){foreach($ext in @('json','csv')){$name='phase-'+$phase+'.'+$ext;$path=Join-Path $resumeCpu $name;if(-not (Test-Path -LiteralPath (Join-Path $attempt $name)) -and (Test-Path -LiteralPath $path)){Copy-Item -LiteralPath $path -Destination $attempt}}}}
        $cpuCode=Invoke-CpuWorker $cpu $attempt
    }
    if((Source-Fingerprint) -ne $sourceHash -or (User-Fingerprint) -ne $profileHash -or (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ne $buildHash){throw 'Inputs changed during CPU measurement.'}
    if(-not (Test-Path -LiteralPath (Join-Path $cpu 'cleanup-ok.txt'))){throw 'Ordinary CPU cleanup not confirmed.'}
    Say ('CPU stage exit: '+$cpuCode+' (0=target met and incremental verified, 2=incremental unverified, 3=CPU target not met, 1=invalid)')
    if($cpuCode -eq 3){$result=3;Say 'CPU TARGET NOT MET.'}
    elseif($cpuCode -eq 2){$result=2;Say 'CPU target met but DNSAPI operation not confirmed.'}
    elseif($cpuCode -ne 0){throw 'CPU stage failed or measurement invalid.'}
    elseif($functionalCode -eq 2){$result=2;Say 'CPU target met; targeted native regression PARTIAL.'}
    else{$result=0;Say 'RC17 targeted regression passed and both CPU targets met. RC15 WAL/native recovery evidence retained; prior browser evidence not repeated; long-term stability and native IPv6 not established.'}
}catch{Say ('ERROR: '+$_.Exception.Message);$result=1}
finally{
    Say ('Final exit: '+$result)
    try{Compress-Archive -Path (Join-Path $root '*') -DestinationPath ($root+'.zip') -CompressionLevel Optimal -ErrorAction Stop;Write-Host ('REPORT ZIP: '+$root+'.zip')}catch{Write-Host ('ZIP ERROR: '+$_.Exception.Message+' | report folder: '+$root);$result=1}
    if($runLock){$runLock.Dispose()}
}
exit $result
