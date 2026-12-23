param(
    [string]$Destination
)

$ErrorActionPreference = 'Stop'
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
if ([string]::IsNullOrWhiteSpace($Destination)) {
    $base = Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime'
    $Destination = Join-Path $base ('source-' + [guid]::NewGuid().ToString('N'))
}
$destinationPath = [IO.Path]::GetFullPath($Destination)
if ($destinationPath.Equals($repoRoot, [StringComparison]::OrdinalIgnoreCase) -or
    $destinationPath.StartsWith($repoRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The isolated copy must be outside the repository.'
}
if (Test-Path -LiteralPath $destinationPath) {
    throw 'Destination already exists; refusing to overwrite existing files.'
}

$appSource = Join-Path $repoRoot 'backend\app'
New-Item -ItemType Directory -Path (Join-Path $destinationPath 'backend\app') -Force | Out-Null
Get-ChildItem -LiteralPath $appSource -Recurse -File |
    Where-Object {
        $relative = $_.FullName.Substring($appSource.TrimEnd('\').Length).TrimStart('\')
        $segments = $relative -split '[\\/]'
        $_.Name -notmatch '(?i)(\.bak\d*$|backup|~$|^\.env(?:\.|$))' -and
        $_.Extension -notin @('.sqlite', '.sqlite3', '.db', '.pem', '.key', '.pyc', '.pyo', '.joblib', '.log') -and
        $segments -notcontains 'data' -and $segments -notcontains 'backups' -and
        $segments -notcontains 'logs'
    } |
    ForEach-Object {
        $relative = $_.FullName.Substring($appSource.TrimEnd('\').Length).TrimStart('\')
        $target = Join-Path (Join-Path $destinationPath 'backend\app') $relative
        New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force | Out-Null
        Copy-Item -LiteralPath $_.FullName -Destination $target
    }
Copy-Item -LiteralPath (Join-Path $repoRoot 'backend\__init__.py') -Destination (Join-Path $destinationPath 'backend\__init__.py')
Copy-Item -LiteralPath (Join-Path $repoRoot 'backend\requirements.txt') -Destination (Join-Path $destinationPath 'backend\requirements.txt')

$modelSource = Join-Path $repoRoot 'experiments\results\attacker_profile_models.joblib'
$modelStatus = 'not copied; generate a synthetic model in this isolated copy before profile recomputation'
if (Test-Path -LiteralPath $modelSource -PathType Leaf) {
    $modelTarget = Join-Path $destinationPath 'experiments\results\attacker_profile_models.joblib'
    New-Item -ItemType Directory -Path (Split-Path -Parent $modelTarget) -Force | Out-Null
    Copy-Item -LiteralPath $modelSource -Destination $modelTarget
    $modelStatus = 'existing trusted profile model copied to isolated runtime'
}

Write-Output "isolated_source=$destinationPath"
Write-Output "profile_model=$modelStatus"
Write-Output 'No databases, signing keys, raw telemetry, backups, environment files, or generated logs were copied.'
