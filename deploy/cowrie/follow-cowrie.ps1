param(
    [string]$ApiUrl = 'http://127.0.0.1:8000',
    [string]$SensorId = 'cowrie-local-01',
    [string]$TokenEnv = 'HONEYPOT_TELEMETRY_INGEST_TOKEN',
    [string]$ContainerName = 'honeypot-cowrie',
    [ValidateRange(1, 60)][int]$PollSeconds = 3,
    [switch]$StartAtEnd,
    [string]$DataDirectory = (Join-Path $env:LOCALAPPDATA 'DAHIN\Cowrie')
)

$ErrorActionPreference = 'Stop'
$api = [Uri]$ApiUrl
if ($api.Scheme -ne 'http' -and $api.Scheme -ne 'https') { throw 'API URL must use HTTP or HTTPS.' }
if (-not $api.IsLoopback) { throw 'This local sensor follower only permits a loopback API URL.' }
$ingestToken = [Environment]::GetEnvironmentVariable($TokenEnv)
if ([string]::IsNullOrWhiteSpace($ingestToken) -or [Text.Encoding]::UTF8.GetByteCount($ingestToken) -lt 32) {
    throw "Environment variable $TokenEnv must contain a telemetry token of at least 32 bytes."
}

$dataPath = [IO.Path]::GetFullPath($DataDirectory)
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$repoPrefix = $repoRoot.TrimEnd('\') + '\'
if ($dataPath.Equals($repoRoot, [StringComparison]::OrdinalIgnoreCase) -or
    $dataPath.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Cowrie log snapshots and cursor must be stored outside the repository.'
}
New-Item -ItemType Directory -Path $dataPath -Force | Out-Null
$snapshot = Join-Path $dataPath 'cowrie.json'
$cursor = Join-Path $dataPath 'cowrie.cursor.json'
$containerLog = '/cowrie/cowrie-git/var/log/cowrie/cowrie.json'
$retrySeconds = 2

Write-Host "Following Cowrie from $ContainerName; summaries only. Press Ctrl+C to stop."
Write-Host "Cursor and restricted raw log copy: $dataPath"
while ($true) {
    $candidate = Join-Path $dataPath 'cowrie.next.json'
    if (Test-Path -LiteralPath $candidate) { Remove-Item -LiteralPath $candidate -Force }
    & docker cp "${ContainerName}:$containerLog" $candidate 2>$null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        throw 'Could not copy Cowrie log. Confirm Docker and the Cowrie container, then rerun with the same data directory.'
    }
    Move-Item -LiteralPath $candidate -Destination $snapshot -Force

    $cliArgs = @(
        '--log-file', $snapshot,
        '--api-url', $ApiUrl,
        '--sensor-id', $SensorId,
        '--token-env', $TokenEnv,
        '--cursor-file', $cursor
    )
    if ($StartAtEnd -and -not (Test-Path -LiteralPath $cursor)) { $cliArgs += '--start-at-end' }
    $output = & python -m app.telemetry.cowrie_cli @cliArgs 2>&1
    $cliExit = $LASTEXITCODE
    if ($output) { $output | ForEach-Object { Write-Host $_ } }
    if ($cliExit -eq 0) {
        $retrySeconds = 2
        Start-Sleep -Seconds $PollSeconds
        continue
    }
    if ($cliExit -eq 3) {
        Write-Warning "Collector/API unavailable; cursor preserved. Retrying in $retrySeconds seconds."
        Start-Sleep -Seconds $retrySeconds
        $retrySeconds = [Math]::Min($retrySeconds * 2, 30)
        continue
    }
    throw 'Cowrie processing stopped on configuration or malformed-log error. The cursor was not advanced past the failed record; review the safe error above before resuming.'
}
