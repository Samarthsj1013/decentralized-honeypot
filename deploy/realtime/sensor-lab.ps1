[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateSet('start','probe','workload','snapshot','status','stop')][string]$Command,
    [string]$DataDirectory = (Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime\sensor-logs'),
    [string]$CowrieContainer = 'honeypot-cowrie',
    [ValidateRange(1,3600)][int]$DurationSeconds = 60,
    [ValidateRange(1,60)][int]$IntervalSeconds = 3
)
$ErrorActionPreference = 'Stop'
$compose = Join-Path $PSScriptRoot 'sensor-compose.yaml'
$zeekContainer = 'dahin-zeek-sensor'
$suricataContainer = 'dahin-suricata-sensor'

function Get-ContainerState([string]$Name) {
    $value = & docker inspect --format '{{.State.Status}}' $Name 2>$null
    if ($LASTEXITCODE -ne 0) { return 'missing' }
    return ([string]$value).Trim()
}
function Assert-Running([string]$Name) {
    if ((Get-ContainerState $Name) -ne 'running') { throw "Required container is not running: $Name" }
}
function Save-LogSnapshot([string]$Container,[string]$Inside,[string]$Destination) {
    $folder = Split-Path -Parent $Destination
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
    $staging = Join-Path $folder ('.snapshot-' + [guid]::NewGuid().ToString('N'))
    try {
        $null = & docker cp "${Container}:$Inside" $staging 2>&1
        if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $staging -PathType Leaf)) { throw "Sensor log is not available yet: ${Container}:$Inside" }
        Move-Item -LiteralPath $staging -Destination $Destination -Force
    } finally { if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Force -ErrorAction SilentlyContinue } }
}
function Get-LatestZeekLogPath([string]$Container) {
    $paths=@(& docker exec $Container find /logs -mindepth 2 -maxdepth 2 -type f -name conn.log 2>$null)
    if($LASTEXITCODE -eq 0){$latest=@($paths|Where-Object {$_ -match '^/logs/run-[0-9]{8}T[0-9]{6}Z/conn\.log$'}|Sort-Object -Descending|Select-Object -First 1);if($latest.Count -gt 0){return [string]$latest[0]}}
    return '/logs/conn.log'
}
function Invoke-ControlledProbe {
    Assert-Running $CowrieContainer; Assert-Running $zeekContainer; Assert-Running $suricataContainer
    $probe = Join-Path (Split-Path -Parent $PSScriptRoot) 'cowrie\local_ssh_probe.py'
    Get-Content -LiteralPath $probe -Raw | & docker exec -i $CowrieContainer /cowrie/cowrie-env/bin/python3 -
    if ($LASTEXITCODE -ne 0) { throw 'The bounded Cowrie loopback probe failed.' }
}

switch ($Command) {
    'start' {
        Assert-Running $CowrieContainer
        & docker compose -f $compose up -d
        if ($LASTEXITCODE -ne 0) { throw 'Could not start the two loopback sensor sidecars.' }
        Assert-Running $zeekContainer; Assert-Running $suricataContainer
        Write-Host 'Zeek and Suricata sidecars are running in Cowrie network namespace; capture interface is loopback only.'
    }
    'probe' {
        Assert-Running $CowrieContainer; Assert-Running $zeekContainer; Assert-Running $suricataContainer
        $probe = Join-Path (Split-Path -Parent $PSScriptRoot) 'cowrie\local_ssh_probe.py'
        Get-Content -LiteralPath $probe -Raw | & docker exec -i $CowrieContainer /cowrie/cowrie-env/bin/python3 -
        if ($LASTEXITCODE -ne 0) { throw 'The bounded loopback Cowrie probe failed.' }
        Write-Host 'Probe was limited to three invented authentication attempts on Cowrie loopback; no shell or command was requested.'
    }
    'workload' {
        Assert-Running $CowrieContainer; Assert-Running $zeekContainer; Assert-Running $suricataContainer
        $watch=[Diagnostics.Stopwatch]::StartNew();$completed=0
        while ($watch.Elapsed.TotalSeconds -lt $DurationSeconds) {
            Invoke-ControlledProbe
            $completed++
            $remaining=$DurationSeconds-$watch.Elapsed.TotalSeconds
            if($remaining -gt 0){Start-Sleep -Seconds ([Math]::Min($IntervalSeconds,$remaining))}
        }
        Write-Host "Controlled loopback workload completed: probes=$completed; each probe is three invented SSH authentication attempts; no shell or command was requested."
    }
    'snapshot' {
        Assert-Running $zeekContainer; Assert-Running $suricataContainer
        Save-LogSnapshot $zeekContainer (Get-LatestZeekLogPath $zeekContainer) (Join-Path $DataDirectory 'zeek\conn.log')
        Save-LogSnapshot $suricataContainer '/var/log/suricata/eve.json' (Join-Path $DataDirectory 'suricata\eve.json')
        Write-Host "Sensor log snapshots copied outside repository: $DataDirectory"
    }
    'status' {
        foreach ($name in @($CowrieContainer,$zeekContainer,$suricataContainer)) {
            [pscustomobject]@{container=$name;state=(Get-ContainerState $name)}
        }
    }
    'stop' {
        & docker compose -f $compose stop zeek suricata
        if ($LASTEXITCODE -ne 0) { throw 'Could not stop the sensor sidecars cleanly.' }
        Write-Host 'Only Zeek/Suricata sidecars were stopped. Cowrie was left untouched; named sensor log volumes were preserved.'
    }
}
