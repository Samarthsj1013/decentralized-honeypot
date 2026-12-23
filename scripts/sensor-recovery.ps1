[CmdletBinding()]
param(
    [string]$CowrieLogPath=(Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime\telemetry\cowrie.json'),
    [string]$ZeekLogPath=(Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime\telemetry\zeek\conn.log'),
    [string]$SuricataEvePath=(Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime\telemetry\suricata\eve.json'),
    [string]$CowrieSensorId='cowrie-local-01',
    [string]$ZeekSensorId='zeek-local-01',
    [string]$SuricataSensorId='suricata-local-01',
    [ValidateRange(10,3600)][int]$RecoveryWindowSeconds=30,
    [switch]$RestartSensors,
    [switch]$RestartBackend,
    [string]$CowrieContainer='honeypot-cowrie',
    [string]$OutputPath=(Join-Path $env:LOCALAPPDATA ('DAHIN\Realtime\sensor-recovery-' + (Get-Date -Format 'yyyyMMddTHHmmssfff') + '.json'))
)
$ErrorActionPreference='Stop'
$repoRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$stateRoot=Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime'
$config=Get-Content (Join-Path $stateRoot 'local-config.json') -Raw | ConvertFrom-Json
$runtime=(Get-Content (Join-Path $stateRoot 'runtime-path.txt') -Raw).Trim()
$python=Join-Path $repoRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $python)) { $python=(Get-Command python -ErrorAction Stop).Source }
$env:PYTHONPATH="$runtime\backend;$runtime"
$env:HONEYPOT_TELEMETRY_INGEST_TOKEN=$config.ingest_token
$env:HONEYPOT_API_READ_TOKEN=$config.read_token
$manager=Join-Path $repoRoot 'scripts\dahin.ps1'
$sensorLab=Join-Path $repoRoot 'deploy\realtime\sensor-lab.ps1'
$inputs=@(
    @{source='cowrie';sensor_id=$CowrieSensorId;path=[IO.Path]::GetFullPath($CowrieLogPath);cursor='cowrie.cursor.json'},
    @{source='zeek';sensor_id=$ZeekSensorId;path=[IO.Path]::GetFullPath($ZeekLogPath);cursor='zeek.cursor.json'},
    @{source='suricata';sensor_id=$SuricataSensorId;path=[IO.Path]::GetFullPath($SuricataEvePath);cursor='suricata.cursor.json'}
)
foreach($input in $inputs){ if(-not (Test-Path -LiteralPath $input.path -PathType Leaf)){throw "Required live $($input.source) snapshot is unavailable."} }
function Get-EventSnapshot {
    # Do not wrap this command in @(...): Windows PowerShell can retain the
    # JSON array as one nested pipeline object, which then makes source fields
    # appear as one joined string instead of individual events.
    $events=Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/events?limit=200' -Headers @{Authorization="Bearer $($config.read_token)"} -TimeoutSec 8
    $ids=@{}
    foreach($sourceName in @('cowrie','zeek','suricata')){$ids[$sourceName]=@($events|Where-Object {$_.source_system -eq $sourceName}|ForEach-Object {$_.event_id})}
    return [pscustomobject]$ids
}
function Get-CursorStates {
    $result=@{}
    foreach($input in $inputs){
        $path=Join-Path (Join-Path $stateRoot 'telemetry') $input.cursor
        if($input.source -eq 'zeek'){
            $latest=Get-ChildItem (Join-Path $stateRoot 'telemetry') -Filter 'zeek-run-*.cursor.json' -File -ErrorAction SilentlyContinue|Sort-Object LastWriteTime -Descending|Select-Object -First 1
            if($latest){$path=$latest.FullName}
        }
        if(Test-Path -LiteralPath $path){try{$cursor=Get-Content $path -Raw|ConvertFrom-Json;$result[$input.source]=[pscustomobject]@{path=$path;offset=[long]$cursor.offset}}catch{$result[$input.source]=[pscustomobject]@{path=$path;offset=$null}}}else{$result[$input.source]=[pscustomobject]@{path=$path;offset=$null}}
    }
    return [pscustomobject]$result
}
function Confirm-ExactDuplicate([string]$Source){
    $events=Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/events?limit=200' -Headers @{Authorization="Bearer $($config.read_token)"} -TimeoutSec 8
    $storedEvent=$events|Where-Object {$_.source_system -eq $Source -and $_.source_event_id}|Select-Object -First 1
    if(-not $storedEvent){return $false}
    $payload=@{
        source_system=$Source;sensor_id=$storedEvent.sensor_id;external_event_id=$storedEvent.source_event_id;occurred_at=$storedEvent.timestamp
        event_type=$storedEvent.telemetry_event_type;severity=$storedEvent.severity;source_ip=$storedEvent.source_ip;destination_ip=$storedEvent.destination_ip
        source_port=$storedEvent.source_port;destination_port=$storedEvent.destination_port;protocol=$storedEvent.protocol;attributes=$storedEvent.attributes
    }|ConvertTo-Json -Depth 8 -Compress
    $response=Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8000/api/v1/telemetry/ingest' -Headers @{Authorization="Bearer $($config.ingest_token)"} -ContentType 'application/json' -Body $payload -TimeoutSec 8
    return $response.duplicate -eq $true -and $response.event.event_id -eq $storedEvent.event_id
}
function Get-ContainerState([string]$Name){$value=& docker inspect --format '{{.State.Status}}' $Name 2>$null;if($LASTEXITCODE -ne 0){return 'missing'};return ([string]$value).Trim()}
try {
    $stage='initial health and cursor snapshot'
    Invoke-RestMethod 'http://127.0.0.1:8000/health' -TimeoutSec 4 | Out-Null
    $before=Get-EventSnapshot; $offsetsBefore=Get-CursorStates
    $recoveryClock=[Diagnostics.Stopwatch]::StartNew()
    if($RestartSensors){
        $stage='sensor restart'
        foreach($name in @($CowrieContainer,'dahin-zeek-sensor','dahin-suricata-sensor')){if((Get-ContainerState $name) -ne 'running'){throw "Cannot safely restart; expected running container: $name"}}
        # Stop only the two sidecars. Their named log volumes are preserved.
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $sensorLab -Command stop | Out-Null
        if($LASTEXITCODE -ne 0){throw 'Sensor sidecar stop failed.'}
        & docker restart $CowrieContainer | Out-Null
        if($LASTEXITCODE -ne 0){throw 'Existing Cowrie container restart failed.'}
        $ready=$false;for($i=0;$i -lt 30;$i++){if((Get-ContainerState $CowrieContainer) -eq 'running'){$ready=$true;break};Start-Sleep -Seconds 1}
        if(-not $ready){throw 'Cowrie did not return to running state.'}
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $sensorLab -Command start | Out-Null
        if($LASTEXITCODE -ne 0){throw 'Zeek/Suricata sidecars did not recover after Cowrie restart.'}
    }
    if($RestartBackend){
        $stage='backend restart'
        & $manager backend-restart | Out-Null
        $healthy=$false;for($i=0;$i -lt 40;$i++){try{Invoke-RestMethod 'http://127.0.0.1:8000/health' -TimeoutSec 2|Out-Null;$healthy=$true;break}catch{Start-Sleep -Milliseconds 500}}
        if(-not $healthy){throw 'Backend did not become healthy after restart.'}
        $stage='telemetry follower recovery'
        & $manager telemetry-restart | Out-Null
        if($LASTEXITCODE -ne 0){throw 'Telemetry follower did not restart with its existing cursors.'}
    }
    # Generate only bounded invented credentials against the loopback Cowrie
    # listener. No shell, command execution, or external destination is used.
    $stage='controlled post-restart sensor workload'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $sensorLab -Command workload -DurationSeconds $RecoveryWindowSeconds -IntervalSeconds 1 | Out-Null
    if($LASTEXITCODE -ne 0){throw 'Controlled loopback sensor workload failed.'}
    $deadline=(Get-Date).AddSeconds(60);$after=$null;$newIdsBySource=@{}
    $stage='waiting for all three post-restart sources'
    do {
        Start-Sleep -Seconds 2; $after=Get-EventSnapshot
        $allObserved=$true
        foreach($source in @('cowrie','zeek','suricata')){$newIdsBySource[$source]=@($after.$source|Where-Object {$_ -notin @($before.$source)});if($newIdsBySource[$source].Count -eq 0){$allObserved=$false}}
    } while((-not $allObserved) -and (Get-Date) -lt $deadline)
    $recoveryClock.Stop()
    $stage='heartbeat, cursor, ledger, and idle replay verification'
    $sensorApi=Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/telemetry/sensors' -Headers @{Authorization="Bearer $($config.read_token)"} -TimeoutSec 5
    $healthBySource=@{}
    foreach($source in @('cowrie','zeek','suricata')){$healthBySource[$source]=@($sensorApi.items|Where-Object {$_.source_system -eq $source -and $_.sensor_id -eq "$source-local-01" -and $_.status -eq 'recent'}).Count -gt 0}
    $offsetsAfter=Get-CursorStates
    # Pause only the manager-owned forwarder for a short isolated replay check.
    # Sensor containers remain running and their logs/cursors are preserved;
    # this prevents periodic Suricata statistics from racing ledger counts.
    & $manager telemetry-stop | Out-Null
    # Let any adapter call already in flight complete before taking the ledger
    # baseline. This avoids attributing an in-flight sensor write to replay.
    Start-Sleep -Seconds 5
    $remainingFollowers=@(Get-CimInstance Win32_Process|Where-Object {$_.CommandLine -like '*run-local-sensors.ps1*' -and $_.ExecutablePath -like '*powershell.exe'}).Count
    if($remainingFollowers -gt 0){throw 'Telemetry forwarder process remained active after the manager stop.'}
    try {
        $ledger=Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/ledger/verify' -Headers @{Authorization="Bearer $($config.read_token)"} -TimeoutSec 8
        $replayCounts=@{}
        foreach($source in @('cowrie','zeek','suricata')){$replayCounts[$source]=Confirm-ExactDuplicate $source}
        $ledgerAfterReplay=Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/ledger/verify' -Headers @{Authorization="Bearer $($config.read_token)"} -TimeoutSec 8
    } finally {
        & $manager telemetry-restart | Out-Null
    }
    Start-Sleep -Seconds 5
    $managedStatus=@(& $manager status | Where-Object { $_ -and $_.PSObject.Properties['name'] })
    $followerRecovered=@($managedStatus|Where-Object {$_.name -eq 'telemetry-follower' -and $_.running -eq $true}).Count -gt 0
    $items=@()
    foreach($source in @('cowrie','zeek','suricata')){
        $beforeCount=@($before.$source).Count;$afterCount=@($after.$source).Count;$newCount=@($newIdsBySource[$source]).Count
        $cursorBefore=$offsetsBefore.$source;$cursorAfter=$offsetsAfter.$source
        $sameGeneration=$cursorBefore.path -eq $cursorAfter.path
        $checkpointValid=$null -ne $cursorBefore.offset -and $null -ne $cursorAfter.offset -and (($sameGeneration -and $cursorAfter.offset -ge $cursorBefore.offset) -or (-not $sameGeneration -and $source -eq 'zeek' -and (Test-Path -LiteralPath $cursorBefore.path) -and (Test-Path -LiteralPath $cursorAfter.path)))
        $duplicateConfirmed=$replayCounts[$source]
        $items += [pscustomobject]@{source=$source;events_before=$beforeCount;events_after=$afterCount;new_events=$newCount;recent_heartbeat=$healthBySource[$source];cursor_offset_before=$cursorBefore.offset;cursor_offset_after=$cursorAfter.offset;checkpoint_persisted=$checkpointValid;exact_replay_confirmed_duplicate=$duplicateConfirmed;status=if($newCount -gt 0 -and $healthBySource[$source] -and $checkpointValid -and $duplicateConfirmed){'PASS'}else{'FAIL'}}
    }
    $result=[ordered]@{schema_version=2;generated_at=(Get-Date).ToUniversalTime().ToString('o');cowrie_restarted=[bool]$RestartSensors;zeek_suricata_restarted=[bool]$RestartSensors;backend_restarted=[bool]$RestartBackend;telemetry_follower_recovered=$followerRecovered;controlled_workload_seconds=$RecoveryWindowSeconds;recovery_seconds=[Math]::Round($recoveryClock.Elapsed.TotalSeconds,3);ledger_valid=[bool]$ledger.valid;ledger_entries_checked=$ledger.entries_checked;ledger_entries_after_duplicate_replay=$ledgerAfterReplay.entries_checked;duplicate_replay_did_not_append=[bool]($ledgerAfterReplay.entries_checked -eq $ledger.entries_checked);sources=$items;notes=@('Containers were restarted without removing or recreating Cowrie or sensor volumes.','All traffic was generated by the existing bounded loopback Cowrie probe.','The manager-owned forwarder was briefly paused so exact duplicate requests could be proven not to append while periodic Suricata statistics continued in the log; the forwarder was then restarted without resetting cursors.','An exact authenticated replay of one persisted event per source returned duplicate=true and left the ledger entry count unchanged.','Recovery duration includes the controlled activity and the time to observe forwarded post-restart events.','A self-reported heartbeat is not independent proof of packet-capture health.')}
    $parent=Split-Path -Parent $OutputPath;New-Item -ItemType Directory -Path $parent -Force|Out-Null
    $result|ConvertTo-Json -Depth 7|Set-Content -LiteralPath $OutputPath -Encoding UTF8
    Write-Host "Recovery report written: $OutputPath"
    if((-not $ledger.valid) -or (-not $result.duplicate_replay_did_not_append) -or (-not $followerRecovered) -or @($items|Where-Object status -ne 'PASS').Count -gt 0){exit 1}
    exit 0
} catch {
    Write-Error ("Sensor/backend recovery check failed safely at $stage ($($_.Exception.GetType().Name)): $($_.Exception.Message)")
    exit 1
}
