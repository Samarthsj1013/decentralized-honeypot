[CmdletBinding()]
param(
    [switch]$RunBrowser,
    [switch]$RunBenchmark,
    [switch]$RunRecovery,
    [switch]$FullSensors,
    [switch]$StartCowrie,
    [switch]$ConfirmLiveSensorOutput,
    [string]$BenchmarkSource,
    [string]$BenchmarkLogPath,
    [string]$BenchmarkSensorId,
    [ValidateRange(1,86400)][int]$BenchmarkDurationSeconds = 60,
    [ValidateRange(1,100)][int]$BenchmarkRepetitions = 1,
    [ValidateRange(1,1000000)][int]$BenchmarkMaxEvents,
    [string]$ZeekLogPath,
    [string]$SuricataEvePath,
    [string]$CowrieLogPath,
    [ValidateRange(1,3600)][int]$RecoveryWindowSeconds = 30,
    [string]$OutputDirectory = (Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime\acceptance')
)
$ErrorActionPreference = 'Continue'
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$manager = Join-Path $PSScriptRoot 'dahin.ps1'
$stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$runDir = Join-Path ([IO.Path]::GetFullPath($OutputDirectory)) $stamp
New-Item -ItemType Directory -Path $runDir -Force | Out-Null
$results = [Collections.Generic.List[object]]::new()
$priorManagedProcesses = 0
$priorMetaPath = Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime\processes.json'
if (Test-Path $priorMetaPath) { try { $priorManagedProcesses = @((Get-Content $priorMetaPath -Raw | ConvertFrom-Json).processes | Where-Object { $_ }).Count } catch {} }
function Add-Result([string]$Name,[string]$Status,[string]$Evidence,[string]$Limit='') { $results.Add([pscustomobject]@{requirement=$Name;status=$Status;evidence=$Evidence;limit=$Limit}) }
function Test-Http([string]$Name,[string]$Url) {
    try { $r=Invoke-RestMethod -Uri $Url -TimeoutSec 5; Add-Result $Name 'PASS' ("HTTP response received from $Url"); return $r }
    catch { Add-Result $Name 'BLOCKED' ("Request failed: " + $_.Exception.GetType().Name) 'Service unavailable or not configured'; return $null }
}

# Prerequisites are reported without dumping environment values or Docker configuration.
$docker = Get-Command docker -ErrorAction SilentlyContinue
if ($docker) {
    try { $version = & docker info --format '{{.ServerVersion}}' 2>$null; if ($LASTEXITCODE -eq 0) { Add-Result 'Docker Engine' 'PASS' "Engine reachable; server version $version" } else { Add-Result 'Docker Engine' 'BLOCKED' 'Docker CLI exists but Engine is inaccessible to this identity.' 'Run this acceptance command in the authorized Windows user session with Docker Desktop available.' } }
    catch { Add-Result 'Docker Engine' 'BLOCKED' 'Docker Engine check failed.' 'Use the normal Windows user session; no Docker permission changes were made.' }
} else { Add-Result 'Docker Engine' 'BLOCKED' 'Docker CLI is not installed or not on PATH.' }
foreach ($tool in @('python','node','npm')) { if (Get-Command $tool -ErrorAction SilentlyContinue) { Add-Result "$tool prerequisite" 'PASS' 'Command is available.' } else { Add-Result "$tool prerequisite" 'BLOCKED' 'Command is unavailable.' } }
foreach ($tool in @('zeek','suricata')) {
    if ($FullSensors) { Add-Result "$tool executable" 'PASS' 'The pinned isolated Docker sensor sidecar is selected; a host executable is not required.' }
    elseif (Get-Command $tool -ErrorAction SilentlyContinue) { Add-Result "$tool executable" 'PASS' 'Native sensor executable is available.' }
    else { Add-Result "$tool executable" 'BLOCKED' 'Native sensor executable was not found.' 'Use -FullSensors for the isolated Docker sensor sidecars.' }
}

# Start only processes owned by the manager; start refuses occupied unowned ports.
try {
    & $manager setup *> (Join-Path $runDir 'setup.log')
    if ($LASTEXITCODE -ne 0 -and -not $?) { throw 'setup command failed' }
    # Reuse a complete, already manager-owned stack. Calling start on that
    # state correctly refuses to relaunch duplicate processes, but must not be
    # reported as an acceptance blocker when health/status already confirm it.
    $managedStatus=@(& $manager status | Where-Object { $_ -and $_.PSObject.Properties['name'] })
    $requiredNames=if($FullSensors){@('backend','frontend','telemetry-follower')}else{@('backend','frontend')}
    $runningNames=@($managedStatus | Where-Object { $_.running -eq $true } | ForEach-Object { [string]$_.name })
    $alreadyReady=@($requiredNames | Where-Object { $_ -notin $runningNames }).Count -eq 0
    if($alreadyReady) {
        Add-Result 'Managed service startup' 'PASS' 'Reused the complete manager-owned service set already running on loopback.'
    } else {
        if ($FullSensors) { & $manager start -Mode full -ZeekLogPath $ZeekLogPath -SuricataEvePath $SuricataEvePath -StartCowrie:$StartCowrie -StartSensorLab -RunSensorProbe *> (Join-Path $runDir 'start.log') }
        else { & $manager start -Mode core *> (Join-Path $runDir 'start.log') }
        if (-not $?) { throw 'start command failed' }
        Add-Result 'Managed service startup' 'PASS' 'Started manager-owned loopback services.'
    }
} catch { Add-Result 'Managed service startup' 'BLOCKED' $_.Exception.GetType().Name 'Review scripts/dahin.ps1 setup/start output and use loopback-only ports.' }

$health = Test-Http 'Backend health' 'http://127.0.0.1:8000/health'
$front = Test-Http 'Frontend availability' 'http://127.0.0.1:5173/'
$liveSourceCounts=@{cowrie=0;zeek=0;suricata=0}
$sensorApiItems=@()
$freshSensorSources=@{}
if($FullSensors) {
    try {
        $baselineEvents=@(Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/events?limit=200' -Headers @{Authorization="Bearer $((Get-Content -LiteralPath (Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime\local-config.json') -Raw|ConvertFrom-Json).read_token)"} -TimeoutSec 8)
        $baselineEventIds=@{};foreach($sourceName in @('cowrie','zeek','suricata')){$baselineEventIds[$sourceName]=@($baselineEvents|Where-Object {$_.source_system -eq $sourceName}|ForEach-Object {$_.event_id})}
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repoRoot 'deploy\realtime\sensor-lab.ps1') -Command probe | Out-Null
        if($LASTEXITCODE -ne 0){throw 'controlled in-container loopback sensor probe failed'}
        $probeDeadline=(Get-Date).AddSeconds(60)
        $missingSources=@('cowrie','zeek','suricata')
        do {
            Start-Sleep -Seconds 2
            $currentEvents=@(Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/events?limit=200' -Headers @{Authorization="Bearer $((Get-Content -LiteralPath (Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime\local-config.json') -Raw|ConvertFrom-Json).read_token)"} -TimeoutSec 8)
            $missingSources=@()
            foreach($sourceName in @('cowrie','zeek','suricata')){$newIds=@($currentEvents|Where-Object {$_.source_system -eq $sourceName -and $_.event_id -notin $baselineEventIds[$sourceName]}|ForEach-Object {$_.event_id});$freshSensorSources[$sourceName]=$newIds.Count -gt 0;if(-not $freshSensorSources[$sourceName]){$missingSources+= $sourceName}}
        } while ($missingSources.Count -gt 0 -and (Get-Date) -lt $probeDeadline)
    } catch { Add-Result 'Fresh three-sensor controlled probe' 'FAIL' $_.Exception.GetType().Name }
}
$cfgPath=Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime\local-config.json'
if (Test-Path $cfgPath) {
    $cfg=Get-Content -LiteralPath $cfgPath -Raw | ConvertFrom-Json
    if($FullSensors) {
        $telemetryRoot=Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime\telemetry'
        if(-not $CowrieLogPath){$CowrieLogPath=Join-Path $telemetryRoot 'cowrie.json'}
        if(-not $ZeekLogPath){$ZeekLogPath=Join-Path $telemetryRoot 'zeek\conn.log'}
        if(-not $SuricataEvePath){$SuricataEvePath=Join-Path $telemetryRoot 'suricata\eve.json'}
        if($RunBenchmark -and -not $BenchmarkLogPath){$BenchmarkLogPath=$CowrieLogPath}
        if($RunBenchmark -and -not $BenchmarkSource){$BenchmarkSource='cowrie'}
        if($RunBenchmark -and -not $BenchmarkSensorId){$BenchmarkSensorId='cowrie-local-01'}
        if($RunBenchmark){$ConfirmLiveSensorOutput=$true}
    }
    $headers=@{ Authorization="Bearer $($cfg.read_token)" }
    try {
        $sensors=Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/telemetry/sensors' -Headers $headers -TimeoutSec 5
        $sensorApiItems=@($sensors.items)
        Add-Result 'Authenticated sensor health API' 'PASS' ("Returned $($sensorApiItems.Count) sensor records.")
        $eventResponse=Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/events?limit=200' -Headers $headers -TimeoutSec 8
        $eventItems=@($eventResponse)
        foreach($sourceName in @('cowrie','zeek','suricata')){ $liveSourceCounts[$sourceName]=@($eventItems | Where-Object {$_.source_system -eq $sourceName}).Count }
        foreach($sourceName in @('cowrie','zeek','suricata')) {
            $heartbeat=@($sensorApiItems|Where-Object {$_.source_system -eq $sourceName -and $_.sensor_id -eq "$sourceName-local-01" -and $_.status -eq 'recent'}).Count -gt 0
            if($FullSensors -and $liveSourceCounts[$sourceName] -gt 0 -and $heartbeat -and $freshSensorSources[$sourceName]) {
                Add-Result "Genuine $sourceName ingestion and heartbeat" 'PASS' ("Backend contains $($liveSourceCounts[$sourceName]) normalized $sourceName events; its authenticated heartbeat is recent.") 'Sensor origin is based on this run’s controlled loopback sensor configuration and observed sensor output.'
            } elseif($FullSensors) {
                Add-Result "Genuine $sourceName ingestion and heartbeat" 'FAIL' ("Expected a new event from this run and a recent heartbeat; observed $($liveSourceCounts[$sourceName]) events, heartbeat=$heartbeat, new_event=$($freshSensorSources[$sourceName]).")
            }
        }
    }
    catch { Add-Result 'Authenticated sensor health API' 'BLOCKED' 'Authenticated read failed.' 'Check backend authentication config; token values are intentionally omitted from report.' }
} else { Add-Result 'Authenticated sensor health API' 'BLOCKED' 'Private local configuration missing.' }

if ($RunBrowser) {
    $browserTest=Join-Path $PSScriptRoot 'browser-smoke.mjs'
    $playwrightAvailable=Test-Path -LiteralPath (Join-Path $repoRoot 'frontend\node_modules\playwright\index.mjs')
    if ($playwrightAvailable) {
        try {
            $oldAdmin=$env:DAHIN_BROWSER_ADMIN_TOKEN; $oldIngest=$env:DAHIN_BROWSER_INGEST_TOKEN; $oldLiveProbe=$env:DAHIN_BROWSER_LIVE_SENSOR_PROBE
            $env:DAHIN_BROWSER_ADMIN_TOKEN=$cfg.admin_token; $env:DAHIN_BROWSER_INGEST_TOKEN=$cfg.ingest_token
            $env:DAHIN_BROWSER_LIVE_SENSOR_PROBE=if($FullSensors){'true'}else{'false'}
            $browserOutput = node $browserTest (Join-Path $runDir 'dashboard-desktop.png') (Join-Path $runDir 'dashboard-mobile.png') 2>&1
            $browserExit=$LASTEXITCODE
            @($browserOutput) | Set-Content -LiteralPath (Join-Path $runDir 'browser-result.json') -Encoding UTF8
            $env:DAHIN_BROWSER_ADMIN_TOKEN=$oldAdmin; $env:DAHIN_BROWSER_INGEST_TOKEN=$oldIngest; $env:DAHIN_BROWSER_LIVE_SENSOR_PROBE=$oldLiveProbe
            if ($browserExit -eq 0) { Add-Result 'Browser rendering and responsive smoke' 'PASS' 'Playwright DOM assertions, SSE update timing, and screenshots completed.' } else { Add-Result 'Browser rendering and responsive smoke' 'FAIL' 'Playwright test returned a nonzero exit code.' }
            if($FullSensors -and $browserExit -eq 0) {
                $browserJson=Get-Content -LiteralPath (Join-Path $runDir 'browser-result.json') -Raw | ConvertFrom-Json
                $latency=$browserJson.live_sensor_to_dom_latency_ms
                if($latency -and $latency.sample_count -ge 3) {
                    Add-Result 'Live sensor to dashboard DOM latency' 'PASS' ("Three controlled Cowrie probe-to-render samples; median=$($latency.median) ms, nearest-rank p95=$($latency.p95_nearest_rank) ms.") $latency.measurement
                } else { Add-Result 'Live sensor to dashboard DOM latency' 'FAIL' 'Browser run completed without three live sensor DOM samples.' }
            }
        }
        catch { Add-Result 'Browser rendering and responsive smoke' 'FAIL' $_.Exception.GetType().Name }
    } else { Add-Result 'Browser rendering and responsive smoke' 'BLOCKED' 'Playwright is not installed in frontend/node_modules.' 'Run npm.cmd install --save-dev playwright, then npx.cmd playwright install chromium and repeat -RunBrowser.' }
} else { Add-Result 'Browser rendering and responsive smoke' 'NOT RUN' 'Use -RunBrowser to execute the prepared real-browser test.' }

if ($RunBenchmark) {
    if ($BenchmarkSource -and $BenchmarkLogPath -and $BenchmarkSensorId -and (Test-Path -LiteralPath $BenchmarkLogPath -PathType Leaf)) {
        if (-not $ConfirmLiveSensorOutput) { Add-Result 'Sustained genuine-sensor benchmark' 'BLOCKED' 'A log was supplied but live-sensor provenance was not explicitly confirmed.' 'Fixture files can exercise throughput code but do not prove sensor-generated output.' }
        else {
            try {
                $workloadJob=$null
                if($FullSensors){
                    $workloadPath=Join-Path $PSScriptRoot '..\deploy\realtime\sensor-lab.ps1'
                    $workloadJob=Start-Job -ScriptBlock { param($path,$seconds) & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $path -Command workload -DurationSeconds $seconds -IntervalSeconds 1 } -ArgumentList $workloadPath,$BenchmarkDurationSeconds
                }
                $managerArgs=@{Command='benchmark';Source=$BenchmarkSource;LogPath=$BenchmarkLogPath;SensorId=$BenchmarkSensorId;BenchmarkRunId=$stamp;DurationSeconds=$BenchmarkDurationSeconds;Repetitions=$BenchmarkRepetitions;PollSeconds=0.5;StartAtEnd=$true}
                if ($PSBoundParameters.ContainsKey('BenchmarkMaxEvents')) { $managerArgs.MaxEvents=$BenchmarkMaxEvents }
                & $manager @managerArgs *> (Join-Path $runDir 'benchmark-console.log')
                $benchmarkSucceeded=$?
                if($workloadJob){Wait-Job -Job $workloadJob -Timeout ($BenchmarkDurationSeconds+45)|Out-Null;$workloadState=$workloadJob.State;$workloadOutput=@(Receive-Job -Job $workloadJob -Keep -ErrorAction SilentlyContinue);$workloadOutput|Set-Content -LiteralPath (Join-Path $runDir 'benchmark-workload.log') -Encoding UTF8;Remove-Job -Job $workloadJob -Force;if($workloadState -ne 'Completed'){$benchmarkSucceeded=$false}}
                $benchmarkFile=Join-Path $env:LOCALAPPDATA "DAHIN\Realtime\benchmark-$BenchmarkSource-$stamp.json"
                # A live producer can finish appending after the timed polling
                # loop's last snapshot. Continue from the same persistent
                # cursor once (without --start-at-end) to collect those fresh
                # workload records rather than declaring an empty sample.
                if(Test-Path -LiteralPath $benchmarkFile){$preliminary=Get-Content -LiteralPath $benchmarkFile -Raw|ConvertFrom-Json;if($preliminary.counts.sensor_records_seen -eq 0){$catchupArgs=@{Command='benchmark';Source=$BenchmarkSource;LogPath=$BenchmarkLogPath;SensorId=$BenchmarkSensorId;BenchmarkRunId=$stamp;DurationSeconds=5;Repetitions=1;PollSeconds=0.5};& $manager @catchupArgs *> (Join-Path $runDir 'benchmark-catchup-console.log');$benchmarkSucceeded=$?}}
                $measurement=Get-Content -LiteralPath $benchmarkFile -Raw | ConvertFrom-Json
                if ($benchmarkSucceeded -and $measurement.counts.sensor_records_seen -gt 0 -and $measurement.error -eq $null) {
                    Add-Result 'Sustained genuine-sensor benchmark' 'PASS' ("Operator-identified live $BenchmarkSource output: $($measurement.counts.sensor_records_seen) records, loss rate $($measurement.counts.event_loss_rate), throughput $($measurement.sustained_records_per_second) records/s; detailed actual metrics in $benchmarkFile") 'Render latency/recovery are unavailable and remain null.'
                } else { Add-Result 'Sustained genuine-sensor benchmark' 'FAIL' 'Benchmark completed with no observed records or recorded adapter error.' }
            } catch {
                $benchmarkError=$_.Exception.Message -replace '(?i)Bearer\s+[^\s"'']+','Bearer [redacted]'
                Set-Content -LiteralPath (Join-Path $runDir 'benchmark-error.txt') -Value $benchmarkError -Encoding UTF8
                Add-Result 'Sustained genuine-sensor benchmark' 'FAIL' "Benchmark execution or result parsing failed ($($_.Exception.GetType().Name))."
            }
        }
    } else { Add-Result 'Sustained genuine-sensor benchmark' 'BLOCKED' 'No live sensor log path, source, and sensor ID were supplied.' 'Fixture input is not accepted as genuine operational evidence.' }
} else { Add-Result 'Sustained genuine-sensor benchmark' 'NOT RUN' 'Use -RunBenchmark after configuring a live sensor workload.' }
if ($RunRecovery) {
    if ($FullSensors -and $CowrieLogPath -and $ZeekLogPath -and $SuricataEvePath) {
        try {
            $recoveryScript=Join-Path $PSScriptRoot 'sensor-recovery.ps1'
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $recoveryScript `
                -CowrieLogPath $CowrieLogPath -ZeekLogPath $ZeekLogPath -SuricataEvePath $SuricataEvePath `
                -RecoveryWindowSeconds $RecoveryWindowSeconds -RestartBackend -RestartSensors
            if ($LASTEXITCODE -eq 0) { Add-Result 'Cowrie/Zeek/Suricata and backend restart recovery' 'PASS' 'All three containers and the backend restarted; new events, recent heartbeats, persistent cursors, valid ledger, and stable idle counts were verified.' }
            else { Add-Result 'Cowrie/Zeek/Suricata and backend restart recovery' 'FAIL' 'The live recovery harness reported a failed sensor, cursor, heartbeat, ledger, or idle-replay check.' }
        } catch { Add-Result 'Sensor/backend restart and cursor recovery' 'FAIL' 'Recovery harness could not complete safely.' }
    } else { Add-Result 'Sensor/backend restart and cursor recovery' 'BLOCKED' 'Recovery requires full sensor mode and the three live sensor logs.' }
} else { Add-Result 'Sensor/backend restart and cursor recovery' 'NOT RUN' 'Use -RunRecovery with all three live sensor log paths.' }
if(-not $FullSensors) {
    Add-Result 'Genuine Zeek ingestion' 'BLOCKED' 'A live Zeek process/log was not started in this run.' 'Run with -FullSensors in an authorized local Docker session.'
    Add-Result 'Genuine Suricata ingestion' 'BLOCKED' 'A live Suricata process/log was not started in this run.' 'Run with -FullSensors in an authorized local Docker session.'
}
if(-not ($FullSensors -and $RunBrowser)) { Add-Result 'Automatic browser update latency' 'BLOCKED' 'Requires full sensor mode and Playwright live-sensor probe mode.' 'Use -FullSensors -RunBrowser.' }
if(-not $RunRecovery) { Add-Result 'Sensor-wide restart recovery' 'NOT RUN' 'Use -RunRecovery with a configured live sensor workload.' }
Add-Result 'Peer synchronization recovery' 'NOT RUN' 'Requires HONEYPOT_NODE_CONFIG and configured trusted peers.' 'Node sync worker starts only when explicit node configuration is present.'
Add-Result 'Actual decoy listener health' 'NOT RUN' 'Requires explicit administrative approval and deployment activation.' 'The acceptance runner does not activate services or change policy.'

if ($priorManagedProcesses -eq 0) {
    & $manager stop *> (Join-Path $runDir 'shutdown.log')
    if (-not $?) { Add-Result 'Temporary managed service shutdown' 'FAIL' 'The manager reported an unsuccessful stop.' }
    else { Add-Result 'Temporary managed service shutdown' 'PASS' 'Only processes started by the manager were stopped.' }
} else { Add-Result 'Temporary managed service shutdown' 'NOT RUN' 'Pre-existing managed processes were left running.' }

$summary=[ordered]@{
    schema_version=1; generated_at=(Get-Date).ToUniversalTime().ToString('o'); branch=(git -C $repoRoot branch --show-current 2>$null)
    results=@($results); counts=@{ pass=@($results | Where-Object status -eq 'PASS').Count; fail=@($results | Where-Object status -eq 'FAIL').Count; blocked=@($results | Where-Object status -eq 'BLOCKED').Count; not_run=@($results | Where-Object status -eq 'NOT RUN').Count }
    operational_verdict='NO-GO unless every required live gate is PASS'
}
$jsonPath=Join-Path $runDir 'acceptance.json'; $mdPath=Join-Path $runDir 'acceptance.md'
$summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
$lines=@('# DAHIN operational acceptance run','',"Generated: $($summary.generated_at)","Branch: $($summary.branch)",'','| Requirement | Status | Evidence | Limit |','|---|---|---|---|')
foreach ($item in $results) { $lines += "| $($item.requirement) | $($item.status) | $($item.evidence.Replace('|','/')) | $($item.limit.Replace('|','/')) |" }
$lines += ''; $lines += "Counts: PASS $($summary.counts.pass), FAIL $($summary.counts.fail), BLOCKED $($summary.counts.blocked), NOT RUN $($summary.counts.not_run)."
$lines += 'A blocked/not-run sensor or browser requirement is not treated as passed.'
$lines | Set-Content -LiteralPath $mdPath -Encoding UTF8
Write-Host "Acceptance JSON: $jsonPath"; Write-Host "Acceptance report: $mdPath"
Write-Host "Counts: PASS=$($summary.counts.pass) FAIL=$($summary.counts.fail) BLOCKED=$($summary.counts.blocked) NOT_RUN=$($summary.counts.not_run)"
if ($summary.counts.fail -gt 0) { exit 1 }
if ($summary.counts.blocked -gt 0 -or $summary.counts.not_run -gt 0) { exit 2 }
exit 0
