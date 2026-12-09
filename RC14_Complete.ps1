# RC14: checkpointed build, functional suite, OFF, ON, cleanup and ZIP.
param([switch]$Fresh,[switch]$ElevatedRun,[string]$RunRoot,[string]$ExpectedSid)
# Single UAC for the complete pipeline; Chrome is delegated to the original ordinary user.
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$reports=Join-Path $PSScriptRoot 'TestReports'
$launchIdentity=[Security.Principal.WindowsIdentity]::GetCurrent()
$launchPrincipal=New-Object Security.Principal.WindowsPrincipal($launchIdentity)
$launchElevated=$launchPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(-not $launchElevated -and -not $ElevatedRun){
    $launchRoot=Join-Path $reports ('RC14-Complete-'+(Get-Date -Format 'yyyyMMdd-HHmmssfff'))
    $launchFunctional=Join-Path $launchRoot 'functional'
    [void][IO.Directory]::CreateDirectory($launchFunctional)
    $launchArgs=@('-NoProfile','-ExecutionPolicy','Bypass','-File',('"'+$PSCommandPath+'"'),'-ElevatedRun','-RunRoot',('"'+$launchRoot+'"'),'-ExpectedSid',$launchIdentity.User.Value)
    if($Fresh){$launchArgs+='-Fresh'}
    $coordinator=$null;$browserWorkerProcess=$null;$launchCode=1;$browserLaunched=$false
    function Stop-BrowserPhases {
        foreach($name in @('baseline-done.txt','browser-done.txt')){
            $path=Join-Path $launchFunctional $name
            $temporary=$path+'.'+[Guid]::NewGuid().ToString('N')+'.tmp'
            try{[IO.File]::WriteAllText($temporary,'stop');try{[IO.File]::Move($temporary,$path)}catch [IO.IOException]{if(-not (Test-Path -LiteralPath $path)){throw}}}finally{if(Test-Path -LiteralPath $temporary){Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue}}
        }
    }
    try{
        Write-Host 'Sideys RC14: confirm ONE Windows UAC prompt. All privileged stages inherit the elevated token.'
        $coordinator=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $launchArgs -Verb RunAs -PassThru
        while(-not $coordinator.HasExited){
            if(-not $browserLaunched -and (Test-Path -LiteralPath (Join-Path $launchFunctional 'browser-worker-request.txt'))){
                $browserLaunched=$true
                $workerArgs=@('-NoProfile','-ExecutionPolicy','Bypass','-File',('"'+(Join-Path $PSScriptRoot 'TestAll.ps1')+'"'),'-OutputFolder',('"'+$launchFunctional+'"'),'-BrowserWorker','-CoordinatorPid',[string]$coordinator.Id)
                try{$browserWorkerProcess=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $workerArgs -NoNewWindow -PassThru}
                catch{Write-Host ('BROWSER WORKER ERROR: '+$_.Exception.Message);Stop-BrowserPhases;[IO.File]::WriteAllText((Join-Path $launchFunctional 'browser-worker-exit.txt'),'1')}
            }
            if($browserWorkerProcess -and $browserWorkerProcess.HasExited -and -not (Test-Path -LiteralPath (Join-Path $launchFunctional 'browser-worker-exit.txt'))){
                Stop-BrowserPhases
                [IO.File]::WriteAllText((Join-Path $launchFunctional 'browser-worker-exit.txt'),'1')
            }
            Start-Sleep -Milliseconds 500
        }
        $coordinator.WaitForExit();$coordinator.Refresh();$launchCode=$coordinator.ExitCode
        $reportZip=$launchRoot+'.zip'
        if(Test-Path -LiteralPath $reportZip){Write-Host ('REPORT ZIP: '+$reportZip)}
        else{Write-Host ('Report folder: '+$launchRoot)}
    }catch{Write-Host ('LAUNCH ERROR: '+$_.Exception.Message);$launchCode=1}
    finally{
        if($coordinator -and -not $coordinator.HasExited -and (Test-Path -LiteralPath (Join-Path $launchFunctional 'browser-worker-request.txt'))){Stop-BrowserPhases}
        if($browserWorkerProcess){$browserWorkerProcess.Dispose()}
        if($coordinator){$coordinator.Dispose()}
    }
    exit $launchCode
}
if(-not $launchElevated){throw 'Elevated coordinator is not elevated.'}
if($ElevatedRun){
    if($launchIdentity.User.Value -ne $ExpectedSid){throw 'UAC used a different Windows account; no tests started.'}
    if(-not $RunRoot){throw 'Run root missing.'}
    $fullRoot=[IO.Path]::GetFullPath($RunRoot)
    if([IO.Path]::GetDirectoryName($fullRoot) -ne [IO.Path]::GetFullPath($reports) -or [IO.Path]::GetFileName($fullRoot) -notmatch '^RC14-Complete-\d{8}-\d{9}$'){throw 'Invalid run root.'}
    $root=$fullRoot
}else{$root=Join-Path $reports ('RC14-Complete-'+(Get-Date -Format 'yyyyMMdd-HHmmssfff'))}
$previous=$null
$functional=Join-Path $root 'functional';$cpu=Join-Path $root 'cpu'
[void][IO.Directory]::CreateDirectory($functional);[void][IO.Directory]::CreateDirectory($cpu)
$encoding=New-Object Text.UTF8Encoding($true)
$summary=Join-Path $root 'COMPLETE.txt';$result=1;$functionalCode=$null;$cpuCode=$null;$runLock=$null;$resumeCpu=$null;$buildHash=$null
function Say([string]$line){Write-Host $line;[IO.File]::AppendAllText($summary,$line+[Environment]::NewLine,$encoding)}
function Source-Fingerprint {
    $files=@(Get-ChildItem -LiteralPath $PSScriptRoot -File | Where-Object {$_.Extension -in @('.cs','.xaml','.csproj','.sln','.config','.manifest','.json','.ps1','.cmd','.ico','.png','.sha256')})
    foreach($sub in @('Core','Windows')){$files+=@(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot $sub) -Recurse -File)}
    $lines=foreach($file in ($files | Sort-Object FullName)){
        $relative=$file.FullName.Substring($PSScriptRoot.Length).TrimStart('\')
        $hash=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        $relative+'|'+$hash
    }
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($lines -join "`n"))))).Replace('-','')}finally{$sha.Dispose()}
}
function User-Fingerprint {
    $data=Join-Path $env:LOCALAPPDATA 'RouteMyHide'
    $parts=foreach($name in @('rules.json','windows-settings.json')){$path=Join-Path $data $name;if(Test-Path -LiteralPath $path){(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash}else{'missing'}}
    return ($parts -join '|')
}
try{
    $runLock=[IO.File]::Open((Join-Path $reports 'RC6-complete.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $probe=[IO.File]::Open((Join-Path $reports 'RC6-cpu-worker.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None);$probe.Dispose()
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=New-Object Security.Principal.WindowsPrincipal($identity)
    $elevated=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if(-not $ElevatedRun){Say 'WARN: already elevated; isolated Chrome tests will be skipped. For full browser coverage run normally.'}
    else{Say '[UAC] Elevated coordinator verified; browser worker uses original user token.'}
    Say 'Sideys RC14 | COMPLETE: build + regression + ordinary WPF CPU benchmark'
    Say 'VPN remains unchanged. No further UAC prompts in this run. At finish the bypass is OFF.'
    $sourceHash=Source-Fingerprint
    [IO.File]::WriteAllText((Join-Path $root 'source.sha256'),$sourceHash)
    $profileHash=User-Fingerprint
    [IO.File]::WriteAllText((Join-Path $root 'profile.sha256'),$profileHash)
    $exe=Join-Path $PSScriptRoot 'bin\Release\Sideys.exe'
    $resume=$false
    if(-not $Fresh){
        $previous=Get-ChildItem -LiteralPath $reports -Directory -Filter 'RC14-Complete-*' | Where-Object {
            $candidateSource=Join-Path $_.FullName 'source.sha256'
            $candidateBuild=Join-Path $_.FullName 'functional\build.sha256'
            $_.FullName -ne $root -and (Test-Path -LiteralPath $candidateSource) -and (Test-Path -LiteralPath $candidateBuild) -and [IO.File]::ReadAllText($candidateSource) -eq $sourceHash
        } | Sort-Object Name -Descending | Select-Object -First 1
    }
    if($previous){
        $oldSource=Join-Path $previous.FullName 'source.sha256'
        $oldProfile=Join-Path $previous.FullName 'profile.sha256'
        $oldFunctional=Join-Path $previous.FullName 'functional'
        $oldBuild=Join-Path $oldFunctional 'build.sha256'
        $oldSummary=Join-Path $previous.FullName 'COMPLETE.txt'
        $oldEngine=Join-Path $oldFunctional 'engine.txt'
        $oldReport=Join-Path $oldFunctional 'TestAll.txt'
        $sourceMatches=(Test-Path -LiteralPath $oldSource) -and [IO.File]::ReadAllText($oldSource) -eq $sourceHash
        $profileMatches=(Test-Path -LiteralPath $oldProfile) -and [IO.File]::ReadAllText($oldProfile) -eq $profileHash
        if($sourceMatches -and (Test-Path -LiteralPath $oldBuild) -and (Test-Path -LiteralPath $exe)){
            $candidate=[IO.File]::ReadAllText($oldBuild).Trim()
            if([Diagnostics.FileVersionInfo]::GetVersionInfo($exe).FileVersion -eq '1.0.0.14' -and (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -eq $candidate){$buildHash=$candidate}
        }
        if($buildHash){
            Say 'RESUME: successful build retained, exact SHA256 verified.'
            foreach($name in @('build.txt','build-exit.txt','build.sha256')){$path=Join-Path $oldFunctional $name;if(Test-Path -LiteralPath $path){Copy-Item -LiteralPath $path -Destination $functional}}
        }
        if($buildHash -and $profileMatches -and (Test-Path -LiteralPath $oldSummary) -and (Test-Path -LiteralPath $oldReport)){
            $oldText=[IO.File]::ReadAllText($oldSummary)
            $engineText=if(Test-Path -LiteralPath $oldEngine){[IO.File]::ReadAllText($oldEngine)}else{''};$reportText=[IO.File]::ReadAllText($oldReport)
            if($oldText -match '(?m)^Regression exit code: ([02]) ' -and ($engineText -match '(?m)^TOTAL: OK=\d+ FAIL=0 ' -and $engineText -match '\[OK\] Final cleanup: owned routes removed' -and $reportText -match 'Engine finished and cleanup completed')){
                $functionalCode=if($oldText -match '(?m)^Regression exit code: 0 '){0}else{2}
                Get-ChildItem -LiteralPath $oldFunctional -Force | Where-Object {$_.Name -notin @('browser-worker-request.txt','browser-worker-exit.txt')} | Copy-Item -Destination $functional -Recurse -Force
                $oldCpu=Join-Path $previous.FullName 'cpu'
                if(Test-Path -LiteralPath $oldCpu){$resumeCpu=Join-Path $root 'previous-cpu';Copy-Item -LiteralPath $oldCpu -Destination $resumeCpu -Recurse -Force
                    foreach($fallbackName in @('cpu-attempt-1','previous-cpu')){
                        $fallback=Join-Path $previous.FullName $fallbackName
                        foreach($phase in @('OFF','ON')){
                            $jsonName='phase-'+$phase+'.json';$csvName='phase-'+$phase+'.csv'
                            if(-not (Test-Path -LiteralPath (Join-Path $resumeCpu $jsonName)) -and (Test-Path -LiteralPath (Join-Path $fallback $jsonName)) -and (Test-Path -LiteralPath (Join-Path $fallback $csvName))){Copy-Item -LiteralPath (Join-Path $fallback $jsonName),(Join-Path $fallback $csvName) -Destination $resumeCpu}
                        }
                    }
                }
                $resume=$true
                Say ('[1/2] RESUME: completed functional suite retained from '+$previous.FullName)
            }
        }
        if(-not $resume){Say 'Functional checkpoint unavailable or inputs changed; RC14 regression required. Earlier versions never substitute for RC14.'}
    }
    if(-not $resume){
        Say '[1/2] Regression suite: native routes, recovery and browser tests.'
        $regressionArgs=@('-NoProfile','-ExecutionPolicy','Bypass','-File',(Join-Path $PSScriptRoot 'TestAll.ps1'),'-OutputFolder',$functional)
        if($ElevatedRun){$regressionArgs+='-ExternalBrowser'}
        if($buildHash){$regressionArgs+=@('-VerifiedBuildHash',$buildHash)}
        & (Join-Path $PSHOME 'powershell.exe') @regressionArgs
        $functionalCode=$LASTEXITCODE
    }
    Say ('Regression exit code: '+$functionalCode+' (0=pass, 2=partial, 1=fail)')
    if($functionalCode -ne 0 -and $functionalCode -ne 2){throw 'Regression or DNS preflight failed; CPU stage not started.'}
    $engineEvidence=Join-Path $functional 'engine.txt'
    if(-not (Test-Path -LiteralPath $engineEvidence) -or [IO.File]::ReadAllText($engineEvidence) -notmatch 'Direct DNS cache reader: live parity in 5 comparisons' -or [IO.File]::ReadAllText($engineEvidence) -match 'DNS READER dnsapi (unavailable|rejected)|DNS INCREMENTAL fallback'){throw 'Incremental/direct reader not confirmed in full regression; CPU stage not started.'}
    if((Source-Fingerprint) -ne $sourceHash){throw 'Sources changed during regression; refusing to benchmark mismatched inputs.'}
    if((User-Fingerprint) -ne $profileHash){throw 'User rules or settings changed during regression.'}
    Say '[2/2] Ordinary WPF CPU benchmark: OFF baseline and automatic ON. Do not click the window.'
    function Invoke-CpuWorker([string]$destination,[string]$resumeFrom){
        [void][IO.Directory]::CreateDirectory($destination)
        $argsWorker=@('-NoProfile','-ExecutionPolicy','Bypass','-File',('"'+(Join-Path $PSScriptRoot 'BenchmarkWorker.ps1')+'"'),'-OutputFolder',('"'+$destination+'"'),'-ExpectedSid',$identity.User.Value)
        if($resumeFrom){$argsWorker+=@('-ResumeFolder',('"'+$resumeFrom+'"'))}
        $worker=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $argsWorker -PassThru
        $clock=[Diagnostics.Stopwatch]::StartNew();$shown=0;$log=Join-Path $destination 'benchmark.txt'
        try{
            do{
                if(Test-Path -LiteralPath $log){
                    try{$lines=@(Get-Content -LiteralPath $log -Encoding UTF8 -ErrorAction Stop);for($i=$shown;$i -lt $lines.Count;$i++){Write-Host $lines[$i]};$shown=$lines.Count}catch{}
                }
                if($worker.HasExited){break}
                Start-Sleep -Seconds 2
            }while($clock.Elapsed.TotalMinutes -lt 12)
            if(-not $worker.HasExited){throw 'CPU worker timeout; it has not been killed. Wait for route cleanup before another run.'}
            $worker.WaitForExit();$worker.Refresh();$code=$worker.ExitCode
            if(Test-Path -LiteralPath $log){$lines=@(Get-Content -LiteralPath $log -Encoding UTF8);for($i=$shown;$i -lt $lines.Count;$i++){Write-Host $lines[$i]}}
            $marker=Join-Path $destination 'worker-exit.txt'
            if(-not [IO.File]::Exists($marker) -or [int][IO.File]::ReadAllText($marker) -ne $code){throw 'CPU worker exit marker missing or inconsistent.'}
            return $code
        }finally{$worker.Dispose()}
    }
    $cpuCode=Invoke-CpuWorker $cpu $resumeCpu
    if($cpuCode -eq 1 -and (Test-Path -LiteralPath (Join-Path $cpu 'cleanup-ok.txt'))){
        Say 'CPU measurement failed but cleanup confirmed. Retrying CPU stage once automatically; no functional rerun.'
        $attempt=Join-Path $root 'cpu-attempt-1'
        Move-Item -LiteralPath $cpu -Destination $attempt
        if($resumeCpu){foreach($phase in @('OFF','ON')){foreach($ext in @('json','csv')){$name='phase-'+$phase+'.'+$ext;$path=Join-Path $resumeCpu $name;if(-not (Test-Path -LiteralPath (Join-Path $attempt $name)) -and (Test-Path -LiteralPath $path)){Copy-Item -LiteralPath $path -Destination $attempt}}}}
        $cpuCode=Invoke-CpuWorker $cpu $attempt
    }
    Say ('CPU stage exit code: '+$cpuCode+' (0=target met and incremental DNSAPI verified, 2=incremental DNSAPI unverified, 3=target not met, 1=invalid or failed)')
    if($cpuCode -eq 3){$result=3;Say 'CPU TARGET NOT MET.'}
    elseif($cpuCode -eq 2){$result=2;Say 'CPU target met but DNSAPI operation not confirmed.'}
    elseif($cpuCode -ne 0){throw 'CPU stage failed or measurement invalid.'}
    elseif($functionalCode -eq 2){$result=2;Say 'CPU target met; functional suite PARTIAL.'}
    else{$result=0;Say 'Implemented tests passed and both CPU targets met.'}
}catch{Say ('ERROR: '+$_.Exception.Message);$result=1}
finally{
    Say ('Final exit: '+$result)
    $archive=$root+'.zip'
    try{Compress-Archive -Path (Join-Path $root '*') -DestinationPath $archive -CompressionLevel Optimal -ErrorAction Stop;Write-Host ('REPORT ZIP: '+$archive)}catch{Write-Host ('ZIP ERROR: '+$_.Exception.Message+' | report folder: '+$root);$result=1}
    if($runLock){$runLock.Dispose()}
}
exit $result
