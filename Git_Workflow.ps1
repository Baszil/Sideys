param([Parameter(Mandatory=$true)][ValidateSet('Publish','CommitPush')][string]$Mode)
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$expectedRemote = 'https://github.com/Baszil/Sideys.git'
function Git-Run {
    & git @args
    if ($LASTEXITCODE -ne 0) { throw ('git ' + ($args -join ' ') + ' failed: ' + $LASTEXITCODE) }
}
function Confirm-Action([string]$Prompt) {
    return ((Read-Host ($Prompt + ' [y/N]')) -match '^(y|yes)$')
}
function Test-AllowedPath([string]$Path) {
    if ($Path -match '(^|/)(\.git|bin|obj|build|TestReports|TestResults|\.vs|\.gradle|\.idea|secrets?)(/|$)') { return $false }
    if ($Path -match '(^|/)(credentials|secrets?|keystore|signing|local|rules|windows-settings|owned-routes)([.-]|$)') { return $false }
    if ($Path -match '[\x00-\x1f"\\]') { return $false }
    if ($Path -eq 'LICENSE' -or $Path -match '^\.github/workflows/[A-Za-z0-9_-]+\.ya?ml$') { return $true }
    if ($Path -match '^(\.gitignore|\.gitattributes|catalog\.json|App\.config|app\.manifest|README\.txt|Sideys\.ico|SideysWindow\.png)$') { return $true }
    if ($Path -match '^(?:[^/]+|(?:Core|Windows|docs|scripts|android|shared|assets)/.+)\.(cs|xaml|csproj|sln|ps1|cmd|md|kt|kts|java|xml|gradle|toml|pro|aidl|c|cpp|h|hpp|cmake|png|svg|ico|webp)$') { return $true }
    if ($Path -match '^android/(gradle\.properties|gradlew|gradlew\.bat|gradle/wrapper/gradle-wrapper\.properties|gradle/wrapper/gradle-wrapper\.jar)$') { return $true }
    return $false
}
try {
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw 'Install Git for Windows first (https://git-scm.com/download/win).' }
    if (-not (Test-Path -LiteralPath '.git' -PathType Container)) { throw 'Extract the complete repository including its .git directory. Do not run git init.' }
    $branch = (Git-Run symbolic-ref --short HEAD).Trim()
    $fetch = @(Git-Run remote get-url --all origin)
    $push = @(Git-Run remote get-url --push --all origin)
    if ($fetch.Count -ne 1 -or $push.Count -ne 1 -or $fetch[0] -cne $expectedRemote -or $push[0] -cne $expectedRemote) { throw 'Unexpected origin URL. No changes were sent.' }
    foreach ($marker in @('MERGE_HEAD','CHERRY_PICK_HEAD','REVERT_HEAD','rebase-merge','rebase-apply')) {
        if (Test-Path -LiteralPath (Join-Path '.git' $marker)) { throw 'Finish the existing Git operation first.' }
    }
    Write-Host "Repository: $expectedRemote`nBranch: $branch"
    Git-Run status --short --branch
    if (@(Git-Run ls-files -ci --exclude-standard).Count -gt 0) { throw 'Ignored files are already tracked. Review them before committing or pushing.' }
    if ($Mode -eq 'CommitPush') {
        $newFiles = @(Git-Run -c core.quotepath=false ls-files --others --exclude-standard)
        $allowed = @($newFiles | Where-Object { Test-AllowedPath $_ })
        $skipped = @($newFiles | Where-Object { -not (Test-AllowedPath $_) })
        if ($skipped.Count) { Write-Host 'Not added (outside source allowlist):'; $skipped | ForEach-Object { Write-Host "  $_" } }
        if ($allowed.Count) { Write-Host 'New source candidates:'; $allowed | ForEach-Object { Write-Host "  $_" } }
        if (-not (Confirm-Action 'Stage tracked changes and listed new source files?')) { Write-Host 'Cancelled.'; exit 0 }
        Git-Run add -u -- .
        foreach ($file in $allowed) { Git-Run --literal-pathspecs add -- $file }
        $staged = @(Git-Run -c core.quotepath=false diff --cached --name-only --diff-filter=ACMRT)
        foreach ($file in $staged) {
            if (-not (Test-AllowedPath $file)) { throw "Unexpected staged file: $file. Review the index; nothing was committed." }
            $bytes = [long](Git-Run cat-file -s (':' + $file))
            if ($bytes -gt 5MB) { throw "Staged file exceeds 5 MiB: $file" }
        }
        if (@(Git-Run diff --cached --name-only).Count) {
            Git-Run diff --cached --name-status
            Git-Run diff --cached --stat
            if (Confirm-Action 'Show full staged diff?') { Git-Run --no-pager diff --cached }
            $message = (Read-Host 'Commit message (empty cancels)').Trim()
            if (-not $message) { Write-Host 'Cancelled; changes remain staged.'; exit 0 }
            Git-Run var GIT_AUTHOR_IDENT
            Git-Run commit -m $message
        } else { Write-Host 'No changes to commit.' }
    } else {
        if (@(Git-Run status --porcelain --untracked-files=no).Count) { throw 'Tracked files are not clean. Use Git_CommitPush.cmd instead.' }
    }
    Git-Run log -1 --oneline
    if (-not (Confirm-Action 'Push committed history and reachable annotated tags to GitHub?')) { Write-Host 'Cancelled; local commits are preserved.'; exit 0 }
    Git-Run push --follow-tags --set-upstream origin ("HEAD:refs/heads/$branch")
    Write-Host 'Push succeeded.' -ForegroundColor Green
    exit 0
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host 'No force-push, reset, clean or automatic pull was performed. Local changes/commits are preserved.'
    exit 1
}
