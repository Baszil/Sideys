$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Version.ps1')
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root
function Git-Run {
    & git @args
    if ($LASTEXITCODE -ne 0) { throw ('git '+($args -join ' ')+' failed: '+$LASTEXITCODE) }
}
try {
    $version = Get-SideysVersion
    $remote = 'https://github.com/Baszil/Sideys.git'
    $fetch = @(Git-Run remote get-url --all origin)
    $push = @(Git-Run remote get-url --push --all origin)
    if ($fetch.Count -ne 1 -or $push.Count -ne 1 -or $fetch[0] -cne $remote -or $push[0] -cne $remote) { throw 'Unexpected origin.' }
    if ((Git-Run symbolic-ref --short HEAD).Trim() -cne 'main') { throw 'Release from main only.' }
    foreach ($marker in @('MERGE_HEAD','CHERRY_PICK_HEAD','REVERT_HEAD','rebase-merge','rebase-apply')) {
        if (Test-Path -LiteralPath (Join-Path '.git' $marker)) { throw 'Finish the existing Git operation first.' }
    }
    if (@(Git-Run status --porcelain --untracked-files=all).Count) { throw 'Commit and push intended changes with Git_CommitPush.cmd first. Review untracked files.' }
    if (@(Git-Run ls-files -ci --exclude-standard).Count) { throw 'Ignored files are tracked; review the repository.' }
    foreach ($file in @('LICENSE','.github/workflows/release-windows.yml','scripts/Build-Release.ps1','scripts/Version.ps1')) {
        Git-Run cat-file -e ('HEAD:'+$file)
    }
    Git-Run fetch origin refs/heads/main:refs/remotes/origin/main --tags
    $head = (Git-Run rev-parse HEAD).Trim()
    if ($head -cne (Git-Run rev-parse refs/remotes/origin/main).Trim()) { throw 'Local main differs from remote main. Synchronize before release.' }
    $remoteTags = @(Git-Run ls-remote --tags origin ('refs/tags/'+$version.Tag) ('refs/tags/'+$version.Tag+'^{}'))
    if ($remoteTags.Count) {
        $peeled = @($remoteTags | Where-Object { $_ -match '\^\{\}$' })
        $line = if ($peeled.Count) { $peeled[0] } else { $remoteTags[0] }
        if (($line -split '\s+')[0] -cne $head) { throw 'Remote version tag points to another commit. Do not move release tags.' }
        Write-Host "Tag $($version.Tag) already published. Check Actions or Releases; no tag was changed."
        exit 0
    }
    Write-Host "Release $($version.Tag) from $head. GitHub will build and publish Windows ZIP."
    if ((Read-Host 'Publish version tag? [y/N]') -notmatch '^(y|yes)$') { Write-Host 'Cancelled.'; exit 0 }
    $local = @(& git tag --list $version.Tag)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot list local tags.' }
    if ($local.Count) {
        if ((Git-Run rev-parse ($version.Tag+'^{commit}')).Trim() -cne $head) { throw 'Local version tag points to another commit. No tag was moved.' }
    } else { Git-Run tag -a $version.Tag -m ('Sideys '+$version.Version) }
    Git-Run push origin ('refs/tags/'+$version.Tag)
    Write-Host 'Tag published. Build/release status: https://github.com/Baszil/Sideys/actions'
    Write-Host 'Downloads: https://github.com/Baszil/Sideys/releases'
    exit 0
} catch { Write-Host $_.Exception.Message -ForegroundColor Red; exit 1 }
