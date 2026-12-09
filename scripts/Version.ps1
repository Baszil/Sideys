$script:SideysVersionRoot = Split-Path -Parent $PSScriptRoot
# Dot-source this helper; AssemblyInfo.cs is the only version authority.
function Get-SideysVersion {
    $root = $script:SideysVersionRoot
    $source = [IO.File]::ReadAllText((Join-Path $root 'AssemblyInfo.cs'))
    $matches = [regex]::Matches($source, '(?m)^\s*internal const string Version = "(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)";\s*$')
    if ($matches.Count -ne 1) { throw 'Expected exactly one SideysVersion.Version declaration in AssemblyInfo.cs.' }
    $m = $matches[0]
    $parts = @(1..3 | ForEach-Object { $m.Groups[$_].Value })
    foreach ($part in $parts) { if ([long]$part -gt 65534) { throw 'Version component exceeds .NET assembly limit.' } }
    $version = $parts -join '.'
    [pscustomobject]@{Version=$version; FileVersion=($version+'.0'); Tag=('v'+$version)}
}
