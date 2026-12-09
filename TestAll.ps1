# Windows PowerShell 5.1. Run as the normal desktop user; UAC is used only for the engine.
param([string]$OutputFolder,[string]$VerifiedBuildHash,[switch]$ExternalBrowser,[switch]$BrowserWorker,[int]$CoordinatorPid)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'scripts\Version.ps1')
$sourceVersion=Get-SideysVersion
Set-Location -LiteralPath $PSScriptRoot
$encoding = New-Object System.Text.UTF8Encoding($true)
$reportFolder = if ($OutputFolder) { [IO.Path]::GetFullPath($OutputFolder) } else { Join-Path $PSScriptRoot ('TestReports\' + (Get-Date -Format 'yyyyMMdd-HHmmssfff')) }
[void][IO.Directory]::CreateDirectory($reportFolder)
$orchestratorPath = Join-Path $reportFolder 'orchestrator.txt'
$browserPath = Join-Path $reportFolder 'browser.txt'
$finalPath = Join-Path $reportFolder 'TestAll.txt'
$enginePath = Join-Path $reportFolder 'engine.txt'
$buildPath = Join-Path $reportFolder 'build.txt'
$buildDone = Join-Path $reportFolder 'build-exit.txt'
$progressOffsets = @{}
$donePath = Join-Path $reportFolder 'browser-done.txt'
$readyPath = Join-Path $reportFolder 'browser-ready.txt'
$baselineReady = Join-Path $reportFolder 'baseline-ready.txt'
$baselineDone = Join-Path $reportFolder 'baseline-done.txt'
$browserResults = New-Object System.Collections.ArrayList
$failed = $false
$warnings = $false
$engine = $null
function Set-PhaseDone([string]$path,[string]$state) {
    if (Test-Path -LiteralPath $path) { return }
    $temporary = $path + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
    try {
        [IO.File]::WriteAllText($temporary,$state)
        try { [IO.File]::Move($temporary,$path) } catch [IO.IOException] { if (-not (Test-Path -LiteralPath $path)) { throw } }
    } finally { if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue } }
}
function Write-Report([string]$path,[string]$line) {
    Write-Host $line
    [IO.File]::AppendAllText($path,$line + [Environment]::NewLine,$encoding)
}
# Read only complete new lines; never block the process writing the log.
function Show-NewLines([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return }
    $stream = $null; $reader = $null
    try {
        $stream = [IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
        $reader = New-Object IO.StreamReader($stream,[Text.Encoding]::UTF8,$true)
        $content = $reader.ReadToEnd()
        $lines = @($content -split '\r?\n')
        $complete = [Math]::Max(0,$lines.Count-1)
        $offset = 0
        if ($progressOffsets.ContainsKey($path)) { $offset = [int]$progressOffsets[$path] }
        for ($lineIndex=$offset; $lineIndex -lt $complete; $lineIndex++) { Write-Host $lines[$lineIndex] }
        $progressOffsets[$path] = $complete
    } catch { } finally {
        if ($reader) { $reader.Dispose() } elseif ($stream) { $stream.Dispose() }
    }
}
function Start-TestBuild([bool]$elevated,[bool]$closeOnly=$false) {
    Write-Report $orchestratorPath '[1/4] Build: closing old instance, clean rebuild, version check.'
    if (-not $elevated) { Write-Report $orchestratorPath 'Confirm the Windows UAC prompt for the build worker (check the taskbar). Cancel UAC to abort.' }
    $workerArgs = @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"' + (Join-Path $PSScriptRoot 'TestBuild.ps1') + '"'),'-ReportFolder',('"' + $reportFolder + '"'))
    if($closeOnly){$workerArgs+=@('-CloseOnly');Remove-Item -LiteralPath $buildDone -ErrorAction SilentlyContinue}
    $powerShellPath = Join-Path $PSHOME 'powershell.exe'
    $worker = $null
    try {
        if ($elevated) { $worker = Start-Process -FilePath $powerShellPath -ArgumentList $workerArgs -PassThru }
        else { $worker = Start-Process -FilePath $powerShellPath -ArgumentList $workerArgs -Verb RunAs -PassThru }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $lastNotice = -10
        while (-not $worker.HasExited -and $clock.Elapsed.TotalSeconds -lt 240) {
            Show-NewLines $buildPath
            if ($clock.Elapsed.TotalSeconds - $lastNotice -ge 10) {
                $lastNotice = $clock.Elapsed.TotalSeconds
                Write-Host ('[BUILD] elapsed {0:N0} s | limit 240 s' -f $lastNotice)
            }
            Start-Sleep -Milliseconds 500
        }
        Show-NewLines $buildPath
        if (-not $worker.HasExited) { throw 'Build timeout. Build worker may still be running; do not start a second build. See build.txt.' }
        if (-not (Test-Path -LiteralPath $buildDone)) { throw 'Build worker exited without completion marker. See build.txt.' }
        $buildCode = [int]([IO.File]::ReadAllText($buildDone))
        if ($buildCode -ne 0) { throw "Build failed: $buildCode. See build.txt." }
    } finally { if ($worker) { $worker.Dispose() } }
}
function Find-Chrome {
    $paths = @()
    foreach ($key in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe','HKLM:\Software\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe')) {
        if (Test-Path -LiteralPath $key) { $paths += (Get-Item -LiteralPath $key).GetValue('') }
    }
    foreach ($base in @($env:LOCALAPPDATA,$env:ProgramFiles,${env:ProgramFiles(x86)})) {
        if ($base) { $paths += (Join-Path $base 'Google\Chrome\Application\chrome.exe') }
    }
    $command = Get-Command chrome.exe -ErrorAction SilentlyContinue
    if ($command) { $paths += $command.Source }
    foreach ($path in $paths) { if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) { return $path } }
    return $null
}
function Test-Browser([string]$chrome,[string]$url,[int]$index,[string]$profile,[string]$phase) {
    $out = Join-Path $reportFolder ('browser-' + $phase + '-' + $index + '.html')
    $err = Join-Path $reportFolder ('browser-' + $phase + '-' + $index + '.stderr.txt')
    $caseProfile = Join-Path $profile ($phase + '-case-' + $index)
    [void][IO.Directory]::CreateDirectory($caseProfile)
    $proc = $null
    $started = $false
    $status = "ERROR"; $title = ""; $bodyLength = 0
    $clock = [Diagnostics.Stopwatch]::StartNew()
    try {
        # One profile per case. Read both pipes concurrently instead of reading locked redirect files.
        $info = New-Object Diagnostics.ProcessStartInfo
        $info.FileName = $chrome
        $info.Arguments = '--headless --dump-dom --timeout=15000 --no-first-run --no-default-browser-check --user-data-dir="' + $caseProfile + '" "' + $url + '"'
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $info.StandardOutputEncoding = [Text.Encoding]::UTF8
        $info.StandardErrorEncoding = [Text.Encoding]::UTF8
        $proc = New-Object Diagnostics.Process
        $proc.StartInfo = $info
        if (-not $proc.Start()) { throw 'Chrome process did not start' }
        $started = $true
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        while (-not $proc.WaitForExit(1000) -and $clock.Elapsed.TotalSeconds -lt 35) { }
        if (-not $proc.HasExited) {
            # Only the test process tree, never the ordinary browser by name.
            & "$env:SystemRoot\System32\taskkill.exe" /PID $proc.Id /T /F 2>&1 | Out-Null
            [void]$proc.WaitForExit(3000)
            $status = 'TIMEOUT'; Write-Report $browserPath ('[ВНИМАНИЕ] Chrome process timeout: ' + $url)
            return $false
        }
        $exitCode = $proc.ExitCode
        if (-not $stdoutTask.Wait(5000) -or -not $stderrTask.Wait(5000)) {
            Write-Report $browserPath ('[ВНИМАНИЕ] Chrome output pipe did not close: ' + $url)
            return $false
        }
        $html = $stdoutTask.Result
        [IO.File]::WriteAllText($out,$html,$encoding)
        [IO.File]::WriteAllText($err,$stderrTask.Result,$encoding)
        $title = [Net.WebUtility]::HtmlDecode([regex]::Match($html,'(?is)<title[^>]*>(.*?)</title>').Groups[1].Value) -replace '\s+',' '
        $body = [regex]::Replace($html,'(?is)<(script|style|template|noscript)\b[^>]*>.*?</\1>',' ')
        $body = ([Net.WebUtility]::HtmlDecode(([regex]::Replace($body,'(?s)<[^>]+>',' '))) -replace '\s+',' ').Trim()
        $bodyLength = $body.Length
        $detail = "$url | exit=$exitCode | $($clock.ElapsedMilliseconds) ms | DOM=$($html.Length) | text=$($body.Length) | title=$title"
        $challengePattern = '(?i)access denied|verify you are human|captcha|проверка безопасности|пройдите проверку|пройти проверку|проверяем браузер|доступ ограничен|доступ запрещ[её]н|проверьте, что вы не робот|just a moment|похоже, нет соединения|сайт недоступен|не удается получить доступ|403 forbidden'
        # A mention in a normal long page (e.g. a technical article) is not evidence of a block.
        $blocked = $title -match $challengePattern -or ($body.Length -lt 2000 -and $body -match $challengePattern) -or $html -match '(?i)chrome-error://chromewebdata|id="main-frame-error"'
        if ($exitCode -ne 0) { Write-Report $browserPath ('[ВНИМАНИЕ] Chrome nonzero exit: ' + $detail); return $false }
        if ($blocked) { $status = "CHALLENGE_OR_ERROR"; Write-Report $browserPath ('[ВНИМАНИЕ] Site response: error or browser challenge: ' + $detail); return $false }
        if ($html -notmatch '(?i)<html' -or $body.Length -lt 100) { $status = 'INCOMPLETE'; Write-Report $browserPath ('[ВНИМАНИЕ] DOM incomplete: ' + $detail); return $false }
        Write-Report $browserPath ('[OK] Chrome DOM smoke (not full functional test): ' + $detail)
        $status = 'DOM_OK'
        return $true
    } catch { Write-Report $browserPath ('[ВНИМАНИЕ] Chrome probe: ' + $url + ' | ' + $_.Exception.Message); return $false }
    finally {
        [void]$browserResults.Add([pscustomobject]@{Phase=$phase; Index=$index; Url=$url; Status=$status; ElapsedMs=$clock.ElapsedMilliseconds; TextLength=$bodyLength; Title=$title})
        if ($proc) {
            if ($started -and -not $proc.HasExited) { & "$env:SystemRoot\System32\taskkill.exe" /PID $proc.Id /T /F 2>&1 | Out-Null; [void]$proc.WaitForExit(3000) }
            $proc.Dispose()
        }
    }
}
function Invoke-BrowserPhases([scriptblock]$EngineAlive,[bool]$skipElevated) {
    $profile = Join-Path ([IO.Path]::GetTempPath()) ('RouteMyHide-Browser-' + [Guid]::NewGuid().ToString('N'))
    try {
        $chrome = Find-Chrome
        foreach ($phase in @('baseline','direct')) {
            $phaseReady = if ($phase -eq 'baseline') { $baselineReady } else { $readyPath }
            $phaseDone = if ($phase -eq 'baseline') { $baselineDone } else { $donePath }
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $lastNotice = -10
            while ((& $EngineAlive) -and -not (Test-Path -LiteralPath $phaseDone) -and -not (Test-Path -LiteralPath $phaseReady) -and $clock.Elapsed.TotalMinutes -lt 12) {
                if (-not $BrowserWorker) { Show-NewLines $enginePath }
                if ($clock.Elapsed.TotalSeconds - $lastNotice -ge 10) {
                    $lastNotice = $clock.Elapsed.TotalSeconds
                    Write-Host ('[ENGINE] {0} | elapsed {1:N0} s | waiting for browser' -f $phase,$lastNotice)
                }
                Start-Sleep -Seconds 1
            }
            if (-not $BrowserWorker) { Show-NewLines $enginePath }
            if ((-not (& $EngineAlive)) -or (Test-Path -LiteralPath $phaseDone) -or -not (Test-Path -LiteralPath $phaseReady)) { throw "Route engine did not reach browser phase: $phase" }
            Write-Report $browserPath ('[3/4] Browser smoke tests: ' + $phase + ' (VPN unchanged).')
            if ($skipElevated) { Write-Report $browserPath '[ПРОПУСК] Browser not launched elevated. Optional full TestAll.ps1 requires an ordinary user for browser phases; RC17_Complete does not run them.'; $script:warnings = $true }
            elseif (-not $chrome) { Write-Report $browserPath '[ПРОПУСК] Chrome not found; no software installed or downloaded.'; $script:warnings = $true }
            else {
                [void][IO.Directory]::CreateDirectory($profile)
                $targets = @(Get-Content -LiteralPath (Join-Path $reportFolder 'browser-targets.txt') -Encoding UTF8 | Where-Object { $_ -match '^https://' })
                Write-Report $browserPath ("Phase: $phase | Chrome: $chrome | targets: " + $targets.Count)
                if ($targets.Count -eq 0) { Write-Report $browserPath '[ПРОПУСК] No enabled groups with hosts.'; $script:warnings = $true }
                $index = 0
                foreach ($url in $targets) {
                    if ((-not (& $EngineAlive)) -or (Test-Path -LiteralPath $phaseDone)) { throw 'Route engine ended before browser stage finished' }
                    $index++
                    Write-Host ('[BROWSER] {0} {1}/{2}: {3}' -f $phase,$index,$targets.Count,$url)
                    if (-not (Test-Browser $chrome $url $index $profile $phase)) { $script:warnings = $true }
                    if (-not $BrowserWorker) { Show-NewLines $enginePath }
                }
            }
            Set-PhaseDone $phaseDone 'done'
            if ([IO.File]::ReadAllText($phaseDone) -ne 'done') { throw "Browser phase stopped: $phase" }
        }
        Write-Report $browserPath '[ПРОПУСК] Maxthon and Firefox: no verified safe automation driver; existing profiles are not touched.'
    } finally {
        if (-not (Test-Path -LiteralPath $baselineDone)) { Set-PhaseDone $baselineDone 'stop' }
        if (-not (Test-Path -LiteralPath $donePath)) { Set-PhaseDone $donePath 'stop' }
        if (Test-Path -LiteralPath $profile) {
            try { Remove-Item -LiteralPath $profile -Recurse -Force -ErrorAction Stop }
            catch { Write-Report $browserPath ('[ВНИМАНИЕ] Temporary test profile not deleted: ' + $profile); $script:warnings = $true }
        }
        if ($browserResults.Count -gt 0) {
            $browserResults | Export-Csv -LiteralPath (Join-Path $reportFolder 'browser-results.csv') -NoTypeInformation -Encoding UTF8
            $pairs = @()
            foreach ($before in @($browserResults | Where-Object {$_.Phase -eq 'baseline'})) {
                $after = $browserResults | Where-Object {$_.Phase -eq 'direct' -and $_.Index -eq $before.Index -and $_.Url -eq $before.Url} | Select-Object -First 1
                if ($null -eq $after) { continue }
                $delta = $null
                if ($before.Status -eq 'DOM_OK' -and $after.Status -eq 'DOM_OK') { $delta = $after.ElapsedMs - $before.ElapsedMs }
                $pairs += [pscustomobject]@{Url=$before.Url; BaselineStatus=$before.Status; DirectStatus=$after.Status; BaselineMs=$before.ElapsedMs; DirectMs=$after.ElapsedMs; DeltaMs=$delta; BaselineText=$before.TextLength; DirectText=$after.TextLength}
                Write-Report $browserPath ("[COMPARE] {0} | {1} {2}ms -> {3} {4}ms | delta={5} (probe wall time, not full page)" -f $before.Url,$before.Status,$before.ElapsedMs,$after.Status,$after.ElapsedMs,$delta)
            }
            if ($pairs.Count -gt 0) { $pairs | Export-Csv -LiteralPath (Join-Path $reportFolder 'browser-comparison.csv') -NoTypeInformation -Encoding UTF8 }
        }
    }
}
$browserRequest = Join-Path $reportFolder 'browser-worker-request.txt'
$browserExit = Join-Path $reportFolder 'browser-worker-exit.txt'
if ($BrowserWorker) {
    $workerCode = 1
    try {
        $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Browser worker must not be elevated.' }
        if ($CoordinatorPid -le 0 -or -not (Test-Path -LiteralPath $browserRequest)) { throw 'Browser worker request missing.' }
        Write-Report $browserPath '[BROWSER WORKER] Ordinary user token verified.'
        Invoke-BrowserPhases { $null -ne (Get-Process -Id $CoordinatorPid -ErrorAction SilentlyContinue) } $false
        $workerCode = if ($warnings) { 2 } else { 0 }
    } catch { Write-Report $browserPath ('[ОШИБКА] Browser worker: '+$_.Exception.Message) }
    finally {
        if (-not (Test-Path -LiteralPath $baselineDone)) { Set-PhaseDone $baselineDone 'stop' }
        if (-not (Test-Path -LiteralPath $donePath)) { Set-PhaseDone $donePath 'stop' }
        Set-PhaseDone $browserExit ([string]$workerCode)
    }
    exit $workerCode
}
function Wait-ExternalBrowserExit([int]$seconds) {
    $watch=[Diagnostics.Stopwatch]::StartNew()
    while (-not (Test-Path -LiteralPath $browserExit) -and $watch.Elapsed.TotalSeconds -lt $seconds) { Start-Sleep -Milliseconds 500 }
    if (-not (Test-Path -LiteralPath $browserExit)) { throw 'Ordinary browser worker did not report completion.' }
    return [int][IO.File]::ReadAllText($browserExit)
}
try {
    Write-Report $orchestratorPath (('Sideys '+$sourceVersion.Version+' | TestAll | ') + (Get-Date -Format 's'))
    Write-Report $orchestratorPath 'Build closes previous RouteMyHide normally. VPN remains on. At finish bypass is OFF.'
    Write-Report $orchestratorPath 'Active route test includes your enabled groups temporarily. Normal browser profiles are untouched.'
    Write-Report $orchestratorPath 'Two browser passes: normal Windows routing (bypass OFF), then bypass ON. Baseline may already use physical routes. DNS cache can warm between passes; timings are indicative only.'
    Write-Report $orchestratorPath 'Reports include actual user rule names, hostnames, IP addresses and adapter settings. Review before sharing.'
    Write-Host ('Report folder: ' + $reportFolder)
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if($ExternalBrowser -and -not $elevated){throw 'External browser mode requires elevated coordinator.'}
    if($VerifiedBuildHash){
        $existingExe=Join-Path $PSScriptRoot 'bin\Release\Sideys.exe'
        if((Get-FileHash -LiteralPath $existingExe -Algorithm SHA256).Hash -ne $VerifiedBuildHash){throw 'Resume build hash mismatch.'}
        Write-Report $orchestratorPath '[1/4] RESUME: previous successful build, exact executable hash verified.'
        if(@(Get-Process -Name Sideys,RouteMyHide -ErrorAction SilentlyContinue).Count -gt 0){Start-TestBuild $elevated $true}
    }else{Start-TestBuild $elevated}
    & "$PSScriptRoot\VerifyBuild.cmd"
    if ($LASTEXITCODE -ne 0) { throw 'EXE version check failed' }
    [IO.File]::WriteAllText((Join-Path $reportFolder 'build.sha256'),(Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'bin\Release\Sideys.exe') -Algorithm SHA256).Hash)
    Write-Report $orchestratorPath '[OK] Build and EXE version'
    Write-Report $orchestratorPath '[DNS PREFLIGHT] Read-only DNSAPI/WMI plus incremental model and real ETW delivery. Long tests start only on success.'
    $preflightExe = Join-Path $PSScriptRoot 'bin\Release\Sideys.exe'
    $preflightPath = Join-Path $reportFolder 'dns-preflight.txt'
    $preflightArgs = @('--test-dns-preflight',('"' + $reportFolder + '"'),$identity.User.Value)
    $preflight = $null
    try {
        if ($elevated) { $preflight = Start-Process -FilePath $preflightExe -ArgumentList $preflightArgs -PassThru }
        else { $preflight = Start-Process -FilePath $preflightExe -ArgumentList $preflightArgs -Verb RunAs -PassThru }
        $preflightClock = [Diagnostics.Stopwatch]::StartNew()
        while (-not $preflight.HasExited -and $preflightClock.Elapsed.TotalSeconds -lt 150) {
            Show-NewLines $preflightPath
            Start-Sleep -Milliseconds 500
        }
        if (-not $preflight.HasExited) { throw 'Read-only DNS preflight timeout; no routing tests started.' }
        $preflight.WaitForExit();$preflight.Refresh()
        Show-NewLines $preflightPath
        if ($preflight.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $preflightPath)) { throw 'DNS preflight failed. See dns-preflight.txt. Long regression and CPU benchmark not started.' }
        if ([IO.File]::ReadAllText($preflightPath) -notmatch '(?m)^TOTAL: OK=8 FAIL=0 WARN=0 SKIP=0\r?$') { throw 'DNS preflight success marker missing.' }
    } finally { if ($preflight) { $preflight.Dispose() } }
    Write-Report $orchestratorPath '[DNS PREFLIGHT] PASS. Continuing normal regression.'
    Write-Report $orchestratorPath '[2/4] Native engine, WPF and HTTPS checks.' 
    if (-not $elevated) { Write-Report $orchestratorPath 'Confirm the Windows UAC prompt for the test engine.' }
    $exe = Join-Path $PSScriptRoot 'bin\Release\Sideys.exe'
    $argsEngine = @('--test-all',('"' + $reportFolder + '"'),$identity.User.Value)
    if ($elevated) { $engine = Start-Process -FilePath $exe -ArgumentList $argsEngine -PassThru }
    else { $engine = Start-Process -FilePath $exe -ArgumentList $argsEngine -Verb RunAs -PassThru }
    Write-Report $orchestratorPath 'Running native route, UI and HTTPS checks. Waiting for browser phase.'
    if ($ExternalBrowser) {
        Set-PhaseDone $browserRequest 'ready'
        foreach ($phase in @('baseline','direct')) {
            $phaseReady = if ($phase -eq 'baseline') { $baselineReady } else { $readyPath }
            $phaseDone = if ($phase -eq 'baseline') { $baselineDone } else { $donePath }
            $clock=[Diagnostics.Stopwatch]::StartNew();$lastNotice=-10
            while (-not $engine.HasExited -and -not (Test-Path -LiteralPath $phaseReady) -and -not (Test-Path -LiteralPath $phaseDone) -and $clock.Elapsed.TotalMinutes -lt 12) {
                Show-NewLines $enginePath
                if ($clock.Elapsed.TotalSeconds-$lastNotice -ge 10) { $lastNotice=$clock.Elapsed.TotalSeconds;Write-Host ('[ENGINE] {0} | {1:N0} s | waiting for browser' -f $phase,$lastNotice) }
                Start-Sleep -Seconds 1
            }
            if (-not (Test-Path -LiteralPath $phaseReady)) { throw "Route engine did not reach browser phase: $phase" }
            Write-Report $orchestratorPath ('[3/4] Browser smoke tests: '+$phase+' (ordinary user worker).')
            $clock.Restart()
            while (-not $engine.HasExited -and -not (Test-Path -LiteralPath $phaseDone) -and $clock.Elapsed.TotalMinutes -lt 16) { Show-NewLines $enginePath;Start-Sleep -Seconds 1 }
            Show-NewLines $enginePath
            if (-not (Test-Path -LiteralPath $phaseDone) -or [IO.File]::ReadAllText($phaseDone) -ne 'done') { throw "Browser phase incomplete: $phase" }
        }
        $browserCode=Wait-ExternalBrowserExit 60
        if ($browserCode -notin @(0,2)) { throw "Browser worker failed: $browserCode" }
        if ($browserCode -eq 2) { $warnings=$true }
    } else {
        Invoke-BrowserPhases { -not $engine.HasExited } $elevated
    }
    # Do not forcibly terminate the engine: it must clean up owned routes.
    Write-Report $orchestratorPath '[4/4] Waiting for route cleanup.'
    $cleanupClock = [Diagnostics.Stopwatch]::StartNew()
    $lastNotice = -10
    while (-not $engine.HasExited -and $cleanupClock.Elapsed.TotalSeconds -lt 180) {
        Show-NewLines $enginePath
        if ($cleanupClock.Elapsed.TotalSeconds - $lastNotice -ge 10) {
            $lastNotice = $cleanupClock.Elapsed.TotalSeconds
            Write-Host ('[CLEANUP] elapsed {0:N0} s' -f $lastNotice)
        }
        Start-Sleep -Seconds 1
    }
    Show-NewLines $enginePath
    if (-not $engine.HasExited) { throw 'Engine cleanup not confirmed. Do not start another test; inspect engine.txt and use RouteMyHide recovery after the engine exits.' }
    $engine.Refresh()
    if ($engine.ExitCode -ne 0) { $failed = $true; Write-Report $orchestratorPath ('[ОШИБКА] Engine exit code ' + $engine.ExitCode) }
    else { Write-Report $orchestratorPath '[OK] Engine finished and cleanup completed' }
} catch {
    $failed = $true
    Write-Report $orchestratorPath ('[ОШИБКА] ' + $_.Exception.Message)
} finally {
    if (-not (Test-Path -LiteralPath $baselineDone)) { Set-PhaseDone $baselineDone 'stop' }
    if (-not (Test-Path -LiteralPath $donePath)) { Set-PhaseDone $donePath 'stop' }
    if ($engine) {
        if (-not $engine.HasExited -and $failed) {
            Write-Report $orchestratorPath 'Failure cleanup: waiting up to 180 seconds for the engine; never force-kill.'
            $abortClock = [Diagnostics.Stopwatch]::StartNew()
            while (-not $engine.HasExited -and $abortClock.Elapsed.TotalSeconds -lt 180) {
                Show-NewLines $enginePath
                Start-Sleep -Seconds 2
            }
            Show-NewLines $enginePath
            if (-not $engine.HasExited) { Write-Report $orchestratorPath '[ОШИБКА] Cleanup not confirmed; do not start a new test until the engine exits and recovery is verified.' }
        }
        $engine.Dispose()
    }
    if ($ExternalBrowser -and (Test-Path -LiteralPath $browserRequest) -and -not (Test-Path -LiteralPath $browserExit)) {
        try { [void](Wait-ExternalBrowserExit 60) } catch { $failed=$true;Write-Report $orchestratorPath ('[ОШИБКА] '+$_.Exception.Message) }
    }
    $sections = @()
    foreach ($path in @($orchestratorPath,$buildPath,$enginePath,$browserPath)) {
        if (Test-Path -LiteralPath $path) { $sections += ('=== ' + [IO.Path]::GetFileName($path) + ' ==='); $reportStream = $null; $reportReader = $null
            try {
                $reportStream = [IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
                $reportReader = New-Object IO.StreamReader($reportStream,[Text.Encoding]::UTF8,$true)
                $sections += $reportReader.ReadToEnd()
            } catch { $sections += ('[ВНИМАНИЕ] Could not read report section: ' + $_.Exception.Message); $warnings = $true }
            finally { if ($reportReader) { $reportReader.Dispose() } elseif ($reportStream) { $reportStream.Dispose() } } }
    }
    if (($sections -join "`n") -match '(?m)^\[ОШИБКА\]') { $failed = $true }
    if (($sections -join "`n") -match '(?m)^\[(ВНИМАНИЕ|ПРОПУСК)\]') { $warnings = $true }
    $result = if ($failed) { 'FAIL / see errors' } elseif ($warnings) { 'PARTIAL / warnings or skipped cases' } else { 'PASS / implemented checks only' }
    $sections += ('=== OVERALL: ' + $result + ' ===')
    [IO.File]::WriteAllLines($finalPath,[string[]]$sections,$encoding)
    Write-Host ('Report: ' + $finalPath)
    Write-Host $result
}
if ($failed) { exit 1 }
if ($warnings) { exit 2 }
exit 0
