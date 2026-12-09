param([switch]$ElevatedRun,[string]$ExpectedSid)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=New-Object Security.Principal.WindowsPrincipal($identity)
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
    if($ElevatedRun){throw 'Elevation failed.'}
    Write-Host 'Sideys RC14: one UAC. Existing EXE only; no build or browser tests.'
    $args=@('-NoProfile','-ExecutionPolicy','Bypass','-File',('"'+$PSCommandPath+'"'),'-ElevatedRun','-ExpectedSid',$identity.User.Value)
    $child=Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $args -Verb RunAs -Wait -PassThru
    exit $child.ExitCode
}
if($ElevatedRun -and $ExpectedSid -ne $identity.User.Value){throw 'Different Windows account; stopped.'}
$reports=Join-Path $PSScriptRoot 'TestReports'
[void][IO.Directory]::CreateDirectory($reports)
$root=Join-Path $reports ('RC14-Profile-'+(Get-Date -Format 'yyyyMMdd-HHmmssfff'))
[void][IO.Directory]::CreateDirectory($root)
$summary=Join-Path $root 'SUMMARY.txt'
function Say([string]$line){Write-Host $line;Add-Content -LiteralPath $summary -Value ((Get-Date -Format o)+' '+$line) -Encoding UTF8}
$lock=$null;$started=$false;$result=1;$wpr=$null
$session='Sideys14_'+[Guid]::NewGuid().ToString('N').Substring(0,12)
function Invoke-Wpr([string]$stage,[string[]]$arguments){
    $out=Join-Path $root ('wpr-'+$stage+'-stdout.txt');$err=Join-Path $root ('wpr-'+$stage+'-stderr.txt')
    Say ('WPR '+$stage+' arguments: '+($arguments -join ' '))
    # Native stderr is not a terminating PowerShell error. Preserve both streams and exit code.
    $p=Start-Process -FilePath $wpr -ArgumentList $arguments -RedirectStandardOutput $out -RedirectStandardError $err -NoNewWindow -Wait -PassThru
    try{$p.Refresh();$code=$p.ExitCode;Say ('WPR '+$stage+' exit code: '+$code);return $code}finally{$p.Dispose()}
}
try{
    $lock=[IO.File]::Open((Join-Path $reports 'RC6-complete.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $probe=[IO.File]::Open((Join-Path $reports 'RC6-cpu-worker.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None);$probe.Dispose()
    $exe=Join-Path $PSScriptRoot 'bin\Release\Sideys.exe'
    if(-not (Test-Path -LiteralPath $exe -PathType Leaf)){throw 'Existing RC14 EXE missing. Nothing rebuilt or tested.'}
    if([Diagnostics.FileVersionInfo]::GetVersionInfo($exe).FileVersion -ne '1.0.0.14'){throw 'Not RC14. Nothing tested.'}
    $hash=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    Say ('EXE SHA256: '+$hash)
    if($hash -ne 'CD7803741A2599F792187B0CA3D5505880E3928D8B614AB855D1A6DDAE1F2E50'){throw 'EXE differs from the measured RC14. Nothing tested.'}
    $pdb=Join-Path $PSScriptRoot 'bin\Release\Sideys.pdb'
    if(Test-Path -LiteralPath $pdb){Copy-Item -LiteralPath $pdb -Destination $root}
    # Prefer the newer installed ADK WPR; never download or install anything.
    $candidates=@()
    foreach($base in @(${env:ProgramFiles(x86)},$env:ProgramFiles)){
        if($base){$candidates+=Join-Path $base 'Windows Kits\10\Windows Performance Toolkit\wpr.exe'}
    }
    $candidates+=Join-Path $env:SystemRoot 'System32\wpr.exe'
    $wpr=$candidates | Where-Object {Test-Path -LiteralPath $_ -PathType Leaf} | Select-Object -First 1
    if(-not $wpr){throw 'Windows WPR is unavailable. No benchmark started.'}
    Say ('WPR path: '+$wpr+' | version: '+[Diagnostics.FileVersionInfo]::GetVersionInfo($wpr).FileVersion)
    $helpCode=Invoke-Wpr 'help-stop' @('-help','stop')
    $helpText=(Get-Content -LiteralPath (Join-Path $root 'wpr-help-stop-stdout.txt') -Raw -ErrorAction SilentlyContinue)+ (Get-Content -LiteralPath (Join-Path $root 'wpr-help-stop-stderr.txt') -Raw -ErrorAction SilentlyContinue)
    if($helpText -notmatch 'skipPdbGen'){throw 'This WPR does not advertise -skipPdbGen. No benchmark started. Use newer Windows Performance Toolkit.'}
    Say 'Preflight: verify recording and saving with -skipPdbGen before touching Sideys.'
    $code=Invoke-Wpr 'preflight-start' @('-start','CPU','-filemode','-instancename',$session)
    if($code -ne 0){throw 'WPR preflight did not start. No benchmark started.'}
    $started=$true
    Start-Sleep -Seconds 4
    $preflight=Join-Path $root 'preflight.etl'
    $code=Invoke-Wpr 'preflight-stop' @('-stop',('"'+$preflight+'"'),'-skipPdbGen','-instancename',$session)
    if($code -ne 0){throw 'WPR preflight save failed. No benchmark started.'}
    $started=$false
    if(-not (Test-Path -LiteralPath $preflight -PathType Leaf) -or (Get-Item -LiteralPath $preflight).Length -le 0){throw 'WPR preflight produced no ETL. No benchmark started.'}
    Say ('Preflight ETL bytes: '+(Get-Item -LiteralPath $preflight).Length)
    Remove-Item -LiteralPath $preflight -Force
    $session='Sideys14_'+[Guid]::NewGuid().ToString('N').Substring(0,12)
    Say 'Diagnostic run only. WPR overhead means CPU values must not replace the ordinary RC14 benchmark.'
    Say 'A trace can contain system-wide process, module, and path metadata.'
    # Diagnostic-only worker, no reuse of ordinary CPU checkpoints.
    $code=Invoke-Wpr 'start' @('-start','CPU','-filemode','-instancename',$session)
    if($code -ne 0){throw 'WPR did not start. No benchmark started.'}
    $started=$true
    $cpu=Join-Path $root 'cpu';[void][IO.Directory]::CreateDirectory($cpu)
    Say '[1/2] Short diagnostic workload: OFF 10 s, warmup 5 s, ON 60 s; automatic cleanup.'
    & (Join-Path $PSHOME 'powershell.exe') -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'RC14_ProfileWorker.ps1') -OutputFolder $cpu -ExpectedSid $identity.User.Value
    $workerCode=$LASTEXITCODE
    Say ('Worker exit: '+$workerCode+' (3 is an ordinary target miss, not a tracing failure).')
    Say '[2/2] Saving CPU stack trace.'
    $etl=Join-Path $root 'cpu.etl'
    $code=Invoke-Wpr 'stop' @('-stop',('"'+$etl+'"'),'-skipPdbGen','-instancename',$session)
    if($code -ne 0){throw 'WPR stop failed; inspect both output streams.'}
    $started=$false
    if(-not (Test-Path -LiteralPath $etl -PathType Leaf) -or (Get-Item -LiteralPath $etl).Length -le 0){throw 'WPR reported success but ETL is missing/empty.'}
    Say ('ETL bytes: '+(Get-Item -LiteralPath $etl).Length)
    Say 'Stack addresses captured; generated .NET native-image PDBs were skipped. Managed symbol resolution may be incomplete.'
    if($workerCode -notin @(0,3) -or -not (Test-Path -LiteralPath (Join-Path $cpu 'cleanup-ok.txt'))){throw 'Trace saved, but worker did not complete with confirmed cleanup and incremental DNS.'}
    $result=0
}catch{Say ('ERROR: '+($_ | Out-String))}
finally{
    if($started){try{$cancel=Invoke-Wpr 'cancel' @('-cancel','-instancename',$session);if($cancel -eq -984076288){Say 'WPR reports no running trace profiles.'}elseif($cancel -ne 0){Say 'WARNING: own WPR instance cancel not confirmed.'}}catch{Say ('WPR cancel error: '+($_ | Out-String))}}
    Say ('Final diagnostic exit: '+$result)
    try{
        $zip=$root+'.zip';Compress-Archive -LiteralPath (Get-ChildItem -LiteralPath $root -Force | Select-Object -ExpandProperty FullName) -DestinationPath $zip -Force -ErrorAction Stop
        Write-Host ('REPORT ZIP: '+$zip)
    }catch{Write-Host ('ZIP ERROR: '+$_+' | report folder: '+$root);$result=1}
    if($lock){$lock.Dispose()}
}
exit $result
