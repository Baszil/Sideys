# Windows PowerShell 5.1; elevated build worker, no nested UAC and no interactive pause.
param([Parameter(Mandatory=$true)][string]$ReportFolder,[switch]$CloseOnly)
$ErrorActionPreference = 'Stop'
# Match cmd/MSBuild UTF-8 output before PowerShell decodes native stdout.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$OutputEncoding = [Console]::OutputEncoding
$code = 1
$log = Join-Path $ReportFolder 'build.txt'
$done = Join-Path $ReportFolder 'build-exit.txt'
$encoding = New-Object System.Text.UTF8Encoding($true)
try {
    Set-Location -LiteralPath $PSScriptRoot
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Build worker is not elevated.' }
    [IO.File]::AppendAllText($log,"[BUILD] Worker started.`r`n",$encoding)
    # Native stderr is also diagnostic output; use Continue while executing cmd.exe.
    $ErrorActionPreference = 'Continue'
    if($CloseOnly){
        $ErrorActionPreference='Stop'
        $session=(Get-Process -Id $PID).SessionId
        $existing=@(Get-Process -Name Sideys,RouteMyHide -ErrorAction SilentlyContinue)
        $signal=$null
        try{
            foreach($old in $existing){if($old.SessionId -ne $session){throw 'RouteMyHide running in another session.'}}
            if($existing.Count -gt 0){
                try{$signal=[Threading.EventWaitHandle]::OpenExisting('Local\RouteMyHide.Shutdown');[void]$signal.Set()}catch [Threading.WaitHandleCannotBeOpenedException]{}
                foreach($old in $existing){if(-not $old.HasExited){[void]$old.CloseMainWindow();if(-not $old.WaitForExit(90000)){throw 'Previous application did not close normally.'}}}
            }
        }finally{if($signal){$signal.Dispose()};foreach($old in $existing){$old.Dispose()}}
        [IO.File]::AppendAllText($log,"[BUILD] Resume: previous process closed; no rebuild.`r`n",$encoding)
        $code=0
    }else{
        & "$env:SystemRoot\System32\cmd.exe" /d /c 'chcp 65001 >nul & call Build.cmd /test' 2>&1 | ForEach-Object {
            [IO.File]::AppendAllText($log,($_.ToString() + [Environment]::NewLine),$encoding)
        }
        $code = $LASTEXITCODE
    }
    $ErrorActionPreference = 'Stop'
} catch {
    [IO.File]::AppendAllText($log,('[BUILD ERROR] ' + $_.Exception.Message + [Environment]::NewLine),$encoding)
    $code = 1
} finally {
    [IO.File]::WriteAllText($done,[string]$code)
}
exit $code
