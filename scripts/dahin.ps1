[CmdletBinding()]
param(
    [Parameter(Position = 0)][ValidateSet('setup','start','stop','restart','backend-restart','telemetry-stop','telemetry-restart','status','verify','logs','benchmark','demo','help')]
    [string]$Command = 'help',
    [ValidateSet('core','full')][string]$Mode = 'core',
    [string]$ZeekLogPath,
    [string]$SuricataEvePath,
    [ValidateSet('cowrie','zeek','suricata')][string]$Source,
    [string]$LogPath,
    [string]$SensorId,
    [string]$BenchmarkRunId,
    [ValidateRange(1,86400)][int]$DurationSeconds = 60,
    [ValidateRange(1,100)][int]$Repetitions = 1,
    [ValidateRange(0.1,60)][double]$PollSeconds = 1,
    [ValidateRange(1,1000000)][int]$MaxEvents,
    [switch]$StartAtEnd,
    [switch]$EnablePeerSync,
    [string]$PeerConfigPath,
    [switch]$StartCowrie,
    [switch]$StartSensorLab,
    [switch]$RunSensorProbe,
    [switch]$FreshRuntime
)

$ErrorActionPreference = 'Stop'
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$stateRoot = Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime'
$runtimeRootFile = Join-Path $stateRoot 'runtime-path.txt'
$metaPath = Join-Path $stateRoot 'processes.json'
$configPath = Join-Path $stateRoot 'local-config.json'
$logRoot = Join-Path $stateRoot 'logs'
$apiOrigin = 'http://127.0.0.1:8000'
$frontOrigin = 'http://127.0.0.1:5173'

function Write-PrivateFile([string]$Path, [string]$Content) {
    $parent = Split-Path -Parent $Path
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
    $parentItem=Get-Item -LiteralPath $parent -Force
    if(($parentItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Local state directory may not be a reparse point.'}
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = Get-Acl -LiteralPath $parent
    $alreadyPrivate = $acl.AreAccessRulesProtected -and $acl.Access.Count -eq 1 -and
        $acl.Access[0].IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq $sid.Value -and
        $acl.Access[0].AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
        (($acl.Access[0].FileSystemRights -band [Security.AccessControl.FileSystemRights]::FullControl) -eq [Security.AccessControl.FileSystemRights]::FullControl)
    if (-not $alreadyPrivate) {
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($existingRule in @($acl.Access)) { $acl.RemoveAccessRuleAll($existingRule) }
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
        Set-Acl -LiteralPath $parent -AclObject $acl
    }
    if (Test-Path -LiteralPath $Path) {
        $item=Get-Item -LiteralPath $Path -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $item.PSIsContainer) { throw 'Refusing to replace a reparse point or directory in local state.' }
    }
    $temporaryPath = Join-Path $parent ('.dahin-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllText($temporaryPath, $Content, (New-Object Text.UTF8Encoding($false)))
        Move-Item -LiteralPath $temporaryPath -Destination $Path -Force
    } finally { if (Test-Path -LiteralPath $temporaryPath) { Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue } }
}
function Get-Config {
    if (-not (Test-Path -LiteralPath $configPath)) { throw 'Run .\scripts\dahin.ps1 setup first.' }
    if(((Get-Item -LiteralPath $configPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Local configuration may not be a reparse point.'}
    return Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
}
function Get-RuntimeRoot {
    if (-not (Test-Path -LiteralPath $runtimeRootFile)) { throw 'Isolated runtime is not configured. Run setup.' }
    if(((Get-Item -LiteralPath $runtimeRootFile -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Runtime pointer may not be a reparse point.'}
    $path = (Get-Content -LiteralPath $runtimeRootFile -Raw).Trim()
    if (-not (Test-Path -LiteralPath (Join-Path $path 'backend\app\main.py'))) { throw 'Configured isolated runtime is missing backend source; rerun setup with a new destination.' }
    return $path
}
function Get-Meta {
    if (Test-Path -LiteralPath $metaPath) { return Get-Content -LiteralPath $metaPath -Raw | ConvertFrom-Json }
    return [pscustomobject]@{ processes = @(); cowrie_started = $false; sensors_started = $false }
}
function Save-Meta($Meta) { Write-PrivateFile $metaPath ($Meta | ConvertTo-Json -Depth 5) }
function Test-TrackedProcess($Entry) {
    try {
        $p = Get-Process -Id ([int]$Entry.pid) -ErrorAction Stop
        $image = [IO.Path]::GetFullPath([string]$p.Path)
        $expectedImage = [IO.Path]::GetFullPath([string]$Entry.image_path)
        $expectedStart=[DateTimeOffset]::Parse([string]$Entry.started_at).UtcDateTime
        $age = [Math]::Abs(($p.StartTime.ToUniversalTime() - $expectedStart).TotalSeconds)
        return $image.Equals($expectedImage, [StringComparison]::OrdinalIgnoreCase) -and $age -lt 2
    } catch { return $false }
}
function Start-Tracked([string]$Name, [string]$File, [string[]]$Arguments, [string]$WorkingDirectory, [hashtable]$Environment, [string]$Identity, [string]$LogFile) {
    $currentMeta = Get-Meta
    $existing = @($currentMeta.processes | Where-Object { $_.name -eq $Name -and (Test-TrackedProcess $_) })
    if ($existing.Count -gt 0) { Write-Host "$Name already running (PID $($existing[0].pid))."; return }
    $quoted = foreach ($arg in $Arguments) {
        $escaped = ([string]$arg).Replace('\\','\\\\').Replace('"','\\"')
        '"' + $escaped + '"'
    }
    $runId=(Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssfffZ')
    $stdout = Join-Path $logRoot "$Name-$runId.out.log"; $stderr = Join-Path $logRoot "$Name-$runId.err.log"
    $oldValues=@{}
    try {
        foreach ($key in $Environment.Keys) {
            $oldValues[$key]=[Environment]::GetEnvironmentVariable($key,'Process')
            [Environment]::SetEnvironmentVariable($key,[string]$Environment[$key],'Process')
        }
        $process = Start-Process -FilePath $File -ArgumentList ($quoted -join ' ') -WorkingDirectory $WorkingDirectory `
            -RedirectStandardOutput $stdout -RedirectStandardError $stderr -WindowStyle Hidden -PassThru
    } finally {
        foreach ($key in $Environment.Keys) { [Environment]::SetEnvironmentVariable($key,$oldValues[$key],'Process') }
    }
    if (-not $process) { throw "Could not start $Name." }
    $meta = Get-Meta
    $meta.processes = @($meta.processes | Where-Object { $_.name -ne $Name }) + @([pscustomobject]@{ name=$Name; pid=$process.Id; identity=$Identity; image_path=$File; started_at=$process.StartTime.ToUniversalTime().ToString('o') })
    Save-Meta $meta
    Write-Host "$Name launcher started (PID $($process.Id)); logs: $stdout and $stderr"
}
function Add-ListenerProcess([string]$Name,[int]$Port,[string]$ExpectedImage,[datetime]$NotBefore) {
    $line = netstat -ano -p tcp | Where-Object { $_ -match "^\s*TCP\s+127\.0\.0\.1:$Port\s+\S+\s+LISTENING\s+(\d+)\s*$" } | Select-Object -First 1
    if (-not $line -or $line -notmatch '(\d+)\s*$') { throw "Could not identify the loopback listener PID on port $Port." }
    $pidValue=[int]$Matches[1]
    $listener=Get-Process -Id $pidValue -ErrorAction Stop
    $image=[IO.Path]::GetFullPath([string]$listener.Path)
    $start=$listener.StartTime.ToUniversalTime()
    if (-not $image.Equals([IO.Path]::GetFullPath($ExpectedImage),[StringComparison]::OrdinalIgnoreCase) -or $start -lt $NotBefore.AddSeconds(-1)) {
        throw "Port $Port is not owned by the just-started expected local service; refusing to track or stop it."
    }
    $meta=Get-Meta
    $meta.processes=@($meta.processes | Where-Object { $_.name -ne $Name }) + @([pscustomobject]@{name=$Name;pid=$pidValue;identity="loopback-$Port";image_path=$image;started_at=$start.ToString('o')})
    Save-Meta $meta
    Write-Host "$Name listener verified on 127.0.0.1:$Port (PID $pidValue)."
}
function Wait-Api {
    for ($i=0; $i -lt 30; $i++) {
        try { $r = Invoke-RestMethod -Uri "$apiOrigin/health" -TimeoutSec 2; if ($r) { return } } catch { Start-Sleep -Seconds 1 }
    }
    throw 'Backend did not become healthy within 30 seconds. Check scripts status and logs.'
}
function Get-NodeExe {
    $node = Get-Command node -ErrorAction SilentlyContinue
    if (-not $node) { throw 'Node.js is required. Install Node LTS, then run setup.' }
    return $node.Source
}
function Get-PythonExe {
    $python=(Get-Command python -ErrorAction Stop).Source
    $version=& $python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
    if($LASTEXITCODE -ne 0 -or $version.Trim() -ne '3.12'){throw 'Python 3.12 is required for this project manager.'}
    return $python
}
function Get-VenvSitePackages {
    $candidate=Join-Path $repoRoot '.venv\Lib\site-packages'
    if(Test-Path -LiteralPath $candidate -PathType Container){ return $candidate }
    return ''
}
function Get-PythonPath([string]$Base) {
    $site=Get-VenvSitePackages
    if($site){return "$Base;$site"}
    return $Base
}

switch ($Command) {
    'help' { Write-Host 'Usage: .\scripts\dahin.ps1 <setup|start|stop|restart|backend-restart|telemetry-stop|telemetry-restart|verify|status|logs|benchmark|demo> [-Mode core|full] [-FreshRuntime]'; break }
    'setup' {
        New-Item -ItemType Directory -Path $stateRoot,$logRoot -Force | Out-Null
        if (-not (Test-Path -LiteralPath $configPath)) {
            $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
            function New-Token { $b=New-Object byte[] 48; $rng.GetBytes($b); return [Convert]::ToBase64String($b) }
            $cfg = [ordered]@{ read_token=(New-Token); admin_token=(New-Token); ingest_token=(New-Token); created_at=(Get-Date).ToUniversalTime().ToString('o') }
            Write-PrivateFile $configPath ($cfg | ConvertTo-Json)
        }
        if ($FreshRuntime -or -not (Test-Path -LiteralPath $runtimeRootFile)) {
            $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repoRoot 'deploy\realtime\prepare-local-copy.ps1')
            if ($LASTEXITCODE -ne 0) { throw 'Isolated runtime copy failed.' }
            $line = @($out | Where-Object { $_ -like 'isolated_source=*' }) | Select-Object -First 1
            if (-not $line) { throw 'Runtime-copy command returned no destination.' }
            Write-PrivateFile $runtimeRootFile ($line.Substring('isolated_source='.Length))
        }
        $runtime = Get-RuntimeRoot
        $venvPython = Join-Path $repoRoot '.venv\Scripts\python.exe'
        if (-not (Test-Path -LiteralPath $venvPython)) { $venvPython = (Get-Command python -ErrorAction Stop).Source }
        $profileModel = Join-Path $runtime 'experiments\results\attacker_profile_models.joblib'
        if (-not (Test-Path -LiteralPath $profileModel)) {
            $modelDirectory=Split-Path -Parent $profileModel
            New-Item -ItemType Directory -Path $modelDirectory -Force | Out-Null
            $env:PYTHONPATH="$runtime\backend;$runtime"
            & $venvPython -m app.profiling.models_ml --output $profileModel `
                --dataset-output (Join-Path $modelDirectory 'attacker_profile_synthetic.csv') `
                --samples-per-category 80 --seed 2026
            if ($LASTEXITCODE -ne 0) { throw 'Synthetic profile model generation failed in the isolated runtime.' }
        }
        $frontendNodeModules = Join-Path $repoRoot 'frontend\node_modules'
        if (-not (Test-Path -LiteralPath $frontendNodeModules)) { throw 'Frontend dependencies are missing. Run npm.cmd install in frontend, then setup again.' }
        $python=Get-PythonExe;$oldPythonPath=$env:PYTHONPATH
        try {
            $env:PYTHONPATH=Get-PythonPath "$runtime\backend;$runtime"
            & $python -c 'import fastapi,uvicorn,cryptography,sklearn'
            if($LASTEXITCODE -ne 0){throw 'Backend runtime dependencies are missing from the selected Python environment.'}
        } finally {$env:PYTHONPATH=$oldPythonPath}
        Write-Host "Setup complete. Isolated backend runtime: $runtime"
        if ($FreshRuntime) { Write-Host 'A new runtime copy was created; previous local runtime directories were preserved.' }
        Write-Host "Private local configuration: $configPath (tokens are not displayed)."
        Write-Host 'The operational API and UI will bind to 127.0.0.1 only.'
        break
    }
    'start' {
        $ownedMeta=Get-Meta
        foreach ($port in @(8000,5173)) {
            $listener=Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
            if ($listener) {
                $owners=@($listener | Select-Object -ExpandProperty OwningProcess -Unique)
                $ours=@($ownedMeta.processes | Where-Object { [int]$_.pid -in $owners -and (Test-TrackedProcess $_) })
                if ($ours.Count -eq 0) { throw "Port $port is occupied by an untracked process; it was not touched." }
            }
        }
        $cfg=Get-Config; $runtime=Get-RuntimeRoot
        New-Item -ItemType Directory -Path $logRoot -Force | Out-Null
        $python = Get-PythonExe
        $model=Join-Path $runtime 'experiments\results\attacker_profile_models.joblib'
        $backendEnv=@{ PYTHONPATH=(Get-PythonPath "$runtime\backend;$runtime"); HONEYPOT_ENV='development'; HONEYPOT_API_READ_TOKEN=$cfg.read_token; HONEYPOT_API_ADMIN_TOKEN=$cfg.admin_token; HONEYPOT_TELEMETRY_INGEST_TOKEN=$cfg.ingest_token; HONEYPOT_CORS_ORIGINS='http://127.0.0.1:5173'; HONEYPOT_LOCAL_DECOY_ENABLED='true'; HONEYPOT_LOOPBACK_DECOY_PORT='8765'; HONEYPOT_AUTO_PROFILE_ENABLED='true'; HONEYPOT_AUTO_PROFILE_MIN_EVENTS='3'; HONEYPOT_AUTO_PROFILE_COOLDOWN_SECONDS='10'; HONEYPOT_PROFILE_MODEL_PATH=$model }
        $backendLaunchAt=(Get-Date).ToUniversalTime()
        Start-Tracked 'backend' $python @('-m','uvicorn','app.main:app','--app-dir','backend','--host','127.0.0.1','--port','8000') $runtime $backendEnv 'uvicorn app.main:app'
        Wait-Api
        $systemPython=(Get-Command python -ErrorAction Stop).Source
        Add-ListenerProcess 'backend-listener' 8000 $systemPython $backendLaunchAt
        $node=Get-NodeExe; $vite=Join-Path $repoRoot 'frontend\node_modules\vite\bin\vite.js'
        if (-not (Test-Path $vite)) { throw 'Vite executable is missing; run npm.cmd install in frontend.' }
        $frontendLaunchAt=(Get-Date).ToUniversalTime()
        Start-Tracked 'frontend' $node @($vite,'--host','127.0.0.1','--port','5173','--strictPort') (Join-Path $repoRoot 'frontend') @{ VITE_PUBLIC_DEMO='false'; VITE_API_BASE_URL="$apiOrigin/api/v1" } $vite 'frontend/node_modules/vite/bin/vite.js'
        $frontReady=$false
        for ($i=0; $i -lt 20; $i++) { try { Invoke-WebRequest "$frontOrigin/" -UseBasicParsing -TimeoutSec 1 | Out-Null; $frontReady=$true; break } catch { Start-Sleep -Milliseconds 500 } }
        if (-not $frontReady) { throw 'Vite did not respond within 10 seconds; inspect its log.' }
        Add-ListenerProcess 'frontend-listener' 5173 $node $frontendLaunchAt
        if ($Mode -eq 'full') {
            $env:COWRIE_BIND_ADDRESS='127.0.0.1'; $env:COWRIE_SSH_HOST_PORT='2222'
            $cowrieCompose=Join-Path $repoRoot 'deploy\cowrie\compose.yaml'
            if ($StartCowrie) {
                $alreadyRunning=@(& docker compose -f $cowrieCompose ps --status running -q cowrie 2>$null)
                $wasRunning=$LASTEXITCODE -eq 0 -and $alreadyRunning.Count -gt 0
                & docker compose -f $cowrieCompose up -d
                if ($LASTEXITCODE -ne 0) { throw 'Cowrie compose failed; API/UI remain available.' }
                $m=Get-Meta; $m.cowrie_started=(-not $wasRunning); Save-Meta $m
            }
            if ($StartSensorLab) {
                $cowrieState=(& docker inspect --format '{{.State.Status}}' honeypot-cowrie 2>$null)
                if ($LASTEXITCODE -ne 0 -or $cowrieState -ne 'running') { throw 'StartSensorLab requires the existing running Cowrie container or -StartCowrie.' }
                $labScript=Join-Path $repoRoot 'deploy\realtime\sensor-lab.ps1'
                $zeekBefore=(& docker inspect --format '{{.State.Status}}' dahin-zeek-sensor 2>$null)
                $zeekExists=$LASTEXITCODE -eq 0
                $suricataBefore=(& docker inspect --format '{{.State.Status}}' dahin-suricata-sensor 2>$null)
                $suricataExists=$LASTEXITCODE -eq 0
                if ($zeekExists -xor $suricataExists) { throw 'A partial sensor lab already exists; inspect its state before manager startup.' }
                $labWasRunning=$zeekExists -and $suricataExists -and $zeekBefore -eq 'running' -and $suricataBefore -eq 'running'
                & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $labScript -Command start
                if ($LASTEXITCODE -ne 0) { throw 'Isolated Zeek/Suricata sensor lab failed to start.' }
                $m=Get-Meta;$m.sensors_started=(-not $labWasRunning);Save-Meta $m
            }
            if ($ZeekLogPath -or $SuricataEvePath -or $StartCowrie -or $StartSensorLab) {
                $ingestEnv=@{ HONEYPOT_TELEMETRY_INGEST_TOKEN=$cfg.ingest_token; PYTHONPATH="$repoRoot\backend;$repoRoot" }
                $runner=Join-Path $repoRoot 'deploy\telemetry\run-local-sensors.ps1'
                $args=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$runner,'-ApiUrl',$apiOrigin,'-SensorTokenEnvironmentVariable','HONEYPOT_TELEMETRY_INGEST_TOKEN','-DataDirectory',(Join-Path $stateRoot 'telemetry'))
                if ($StartCowrie) { $args += @('-StartCowrie','-CowrieStartAtEnd') }
                if ($ZeekLogPath) { $args += @('-ZeekLogPath',$ZeekLogPath) }
                if ($SuricataEvePath) { $args += @('-SuricataEvePath',$SuricataEvePath) }
                if ($StartSensorLab) { $args += @('-ZeekContainer','dahin-zeek-sensor','-SuricataContainer','dahin-suricata-sensor') }
                $args += @('-CowrieContainer','honeypot-cowrie')
                Start-Tracked 'telemetry-follower' (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') $args $repoRoot $ingestEnv $runner
            }
            if ($RunSensorProbe) {
                if (-not $StartSensorLab) { throw '-RunSensorProbe requires -StartSensorLab in full mode.' }
                Start-Sleep -Seconds 3
                & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repoRoot 'deploy\realtime\sensor-lab.ps1') -Command probe
                if ($LASTEXITCODE -ne 0) { throw 'Bounded Cowrie loopback probe failed.' }
                Write-Host 'Probe launched; the continuous follower forwards sensor records with persistent source cursors.'
            }
            if (-not [string]::IsNullOrWhiteSpace($env:HONEYPOT_NODE_CONFIG)) {
                if (-not $EnablePeerSync) { Write-Host 'Peer sync config is present but sync is opt-in; add -EnablePeerSync to start it.' }
            }
            if ($EnablePeerSync) {
                if ([string]::IsNullOrWhiteSpace($PeerConfigPath)) { $PeerConfigPath=$env:HONEYPOT_NODE_CONFIG }
                if ([string]::IsNullOrWhiteSpace($PeerConfigPath)) { throw 'Peer sync requires an explicit -PeerConfigPath outside the repository.' }
                $resolvedPeerConfig=[IO.Path]::GetFullPath($PeerConfigPath)
                if (-not (Test-Path -LiteralPath $resolvedPeerConfig -PathType Leaf)) { throw 'Peer config file was not found.' }
                if(((Get-Item -LiteralPath $resolvedPeerConfig -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Peer config may not be a reparse point.'}
                if ($resolvedPeerConfig.StartsWith($repoRoot.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)) { throw 'Peer config must be outside the repository to avoid accidental source/data coupling.' }
                Start-Tracked 'peer-sync' $python @('-m','app.network.sync_worker','--interval-seconds','10') $repoRoot @{ PYTHONPATH=(Get-PythonPath "$repoRoot\backend;$repoRoot"); HONEYPOT_NODE_CONFIG=$resolvedPeerConfig } 'app.network.sync_worker'
            }
        }
        Write-Host "Backend: $apiOrigin/health; dashboard: $frontOrigin"
        if ($Mode -eq 'core') { Write-Host 'Core mode is API+dashboard only; it is not full sensor acceptance.' }
        break
    }
    'stop' {
        $meta=Get-Meta
        $entries=@($meta.processes)
        [array]::Reverse($entries)
        foreach ($entry in $entries) {
            if (Test-TrackedProcess $entry) { Stop-Process -Id ([int]$entry.pid) -ErrorAction SilentlyContinue; Write-Host "Stopped tracked $($entry.name) (PID $($entry.pid))." }
            else { Write-Host "Skipped $($entry.name): tracked process is no longer running or identity changed." }
        }
        $meta.processes=@()
        if ($meta.sensors_started) { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repoRoot 'deploy\realtime\sensor-lab.ps1') -Command stop | Out-Null; $meta.sensors_started=$false }
        if ($meta.cowrie_started) { & docker compose -f (Join-Path $repoRoot 'deploy\cowrie\compose.yaml') stop cowrie | Out-Null; $meta.cowrie_started=$false; Write-Host 'Stopped Cowrie without deleting its volume.' }
        Save-Meta $meta; break
    }
    'restart' { & $PSCommandPath stop; if (-not $?) { throw 'Stop failed; refusing restart.' }; & $PSCommandPath start -Mode $Mode -ZeekLogPath $ZeekLogPath -SuricataEvePath $SuricataEvePath -StartCowrie:$StartCowrie -StartSensorLab:$StartSensorLab -RunSensorProbe:$RunSensorProbe -EnablePeerSync:$EnablePeerSync -PeerConfigPath $PeerConfigPath; break }
    'backend-restart' {
        $meta=Get-Meta
        foreach($entry in @($meta.processes | Where-Object { $_.name -in @('backend-listener','backend') })) {
            if(Test-TrackedProcess $entry){Stop-Process -Id ([int]$entry.pid) -ErrorAction SilentlyContinue;Write-Host "Restarting manager-owned $($entry.name)."}
        }
        $meta.processes=@($meta.processes | Where-Object { $_.name -notin @('backend-listener','backend') });Save-Meta $meta
        $cfg=Get-Config;$runtime=Get-RuntimeRoot;$python=Get-PythonExe
        $model=Join-Path $runtime 'experiments\results\attacker_profile_models.joblib'
        $envs=@{PYTHONPATH=(Get-PythonPath "$runtime\backend;$runtime");HONEYPOT_ENV='development';HONEYPOT_API_READ_TOKEN=$cfg.read_token;HONEYPOT_API_ADMIN_TOKEN=$cfg.admin_token;HONEYPOT_TELEMETRY_INGEST_TOKEN=$cfg.ingest_token;HONEYPOT_CORS_ORIGINS='http://127.0.0.1:5173';HONEYPOT_LOCAL_DECOY_ENABLED='true';HONEYPOT_LOOPBACK_DECOY_PORT='8765';HONEYPOT_AUTO_PROFILE_ENABLED='true';HONEYPOT_AUTO_PROFILE_MIN_EVENTS='3';HONEYPOT_AUTO_PROFILE_COOLDOWN_SECONDS='10';HONEYPOT_PROFILE_MODEL_PATH=$model}
        $launched=(Get-Date).ToUniversalTime();Start-Tracked 'backend' $python @('-m','uvicorn','app.main:app','--app-dir','backend','--host','127.0.0.1','--port','8000') $runtime $envs 'uvicorn app.main:app'
        Wait-Api;Add-ListenerProcess 'backend-listener' 8000 (Get-Command python).Source $launched
        Write-Host 'Backend restarted; frontend and external sensor containers were left running.'
        break
    }
    'telemetry-restart' {
        # Restart only the manager-owned sensor collector. Its authenticated
        # source cursors remain untouched in local state.
        $meta=Get-Meta
        foreach($entry in @($meta.processes | Where-Object { $_.name -eq 'telemetry-follower' })) {
            if(Test-TrackedProcess $entry){Stop-Process -Id ([int]$entry.pid) -ErrorAction SilentlyContinue;Write-Host 'Stopping the manager-owned telemetry follower.'}
        }
        $meta.processes=@($meta.processes | Where-Object { $_.name -ne 'telemetry-follower' });Save-Meta $meta
        $cowrieState=(& docker inspect --format '{{.State.Status}}' honeypot-cowrie 2>$null)
        $zeekState=(& docker inspect --format '{{.State.Status}}' dahin-zeek-sensor 2>$null)
        $suricataState=(& docker inspect --format '{{.State.Status}}' dahin-suricata-sensor 2>$null)
        if($LASTEXITCODE -ne 0 -or $cowrieState -ne 'running' -or $zeekState -ne 'running' -or $suricataState -ne 'running'){throw 'Telemetry restart requires running Cowrie, Zeek, and Suricata containers.'}
        $cfg=Get-Config;$ingestEnv=@{HONEYPOT_TELEMETRY_INGEST_TOKEN=$cfg.ingest_token;PYTHONPATH="$repoRoot\backend;$repoRoot"}
        $runner=Join-Path $repoRoot 'deploy\telemetry\run-local-sensors.ps1'
        $followerArgs=@('-NoProfile','-ExecutionPolicy','Bypass','-File',$runner,'-ApiUrl',$apiOrigin,'-SensorTokenEnvironmentVariable','HONEYPOT_TELEMETRY_INGEST_TOKEN','-DataDirectory',(Join-Path $stateRoot 'telemetry'),'-CowrieContainer','honeypot-cowrie','-ZeekContainer','dahin-zeek-sensor','-SuricataContainer','dahin-suricata-sensor')
        Start-Tracked 'telemetry-follower' (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') $followerArgs $repoRoot $ingestEnv $runner
        Write-Host 'Telemetry follower restarted with persistent cursors; no log or event data was removed.'
        break
    }
    'telemetry-stop' {
        $meta=Get-Meta
        foreach($entry in @($meta.processes | Where-Object { $_.name -eq 'telemetry-follower' })) {
            if(Test-TrackedProcess $entry){Stop-Process -Id ([int]$entry.pid) -ErrorAction SilentlyContinue;Write-Host 'Stopped the manager-owned telemetry follower; sensor cursors and logs were preserved.'}
            else {Write-Host 'Telemetry follower is already stopped or its process identity no longer matches.'}
        }
        $meta.processes=@($meta.processes | Where-Object { $_.name -ne 'telemetry-follower' });Save-Meta $meta
        break
    }
    'status' {
        $meta=Get-Meta
        foreach ($entry in $meta.processes) { [pscustomobject]@{ name=$entry.name; pid=$entry.pid; running=(Test-TrackedProcess $entry); started=$entry.started } }
        foreach ($port in @(8000,5173,8765)) { $l=Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue; [pscustomobject]@{ name="port-$port"; listening=[bool]$l; owner_pids=(@($l | Select-Object -ExpandProperty OwningProcess -Unique) -join ',') } }
        try { Invoke-RestMethod "$apiOrigin/health" -TimeoutSec 3 | Select-Object status,ledger_integrity } catch { Write-Host 'API health: unavailable' }
        break
    }
    'verify' {
        & $PSCommandPath status
        $cfg=Get-Config; $headers=@{Authorization="Bearer $($cfg.read_token)"}
        try {
            $sensors=Invoke-RestMethod "$apiOrigin/api/v1/telemetry/sensors" -Headers $headers -TimeoutSec 4
            $ledger=Invoke-RestMethod "$apiOrigin/api/v1/ledger/verify" -Headers $headers -TimeoutSec 4
            $analysis=Invoke-RestMethod "$apiOrigin/api/v1/telemetry/analysis" -Headers $headers -TimeoutSec 4
            [pscustomobject]@{sensor_count=$sensors.items.Count;ledger_valid=$ledger.valid;ledger_entries=$ledger.entries_checked;analysis_state=$analysis.state}
            if (-not $ledger.valid) { throw 'Ledger verification returned invalid.' }
        } catch { throw 'Authenticated verification failed; confirm services and local auth configuration. Values were not printed.' }
        break
    }
    'logs' { Get-ChildItem -LiteralPath $logRoot -File -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "--- $($_.Name) ---"; Get-Content -LiteralPath $_.FullName -Tail 60 }; break }
    'benchmark' {
        if (-not $Source -or [string]::IsNullOrWhiteSpace($LogPath) -or [string]::IsNullOrWhiteSpace($SensorId)) { throw 'benchmark requires -Source, -LogPath, and -SensorId.' }
        $cfg=Get-Config; $runtime=Get-RuntimeRoot
        $python=Join-Path $repoRoot '.venv\Scripts\python.exe'; if (-not (Test-Path $python)) { $python=(Get-Command python -ErrorAction Stop).Source }
        $oldIngest=$env:HONEYPOT_TELEMETRY_INGEST_TOKEN; $oldRead=$env:HONEYPOT_API_READ_TOKEN; $oldPath=$env:PYTHONPATH
        try {
            # Benchmark/adapter code is read-only with respect to local stores;
            # use the checked-out module revision so a prior isolated runtime
            # copy cannot silently omit newly added measurement options.
            $env:HONEYPOT_TELEMETRY_INGEST_TOKEN=$cfg.ingest_token; $env:HONEYPOT_API_READ_TOKEN=$cfg.read_token; $env:PYTHONPATH=(Get-PythonPath "$repoRoot\backend;$repoRoot")
            $runSuffix=''
            if(-not [string]::IsNullOrWhiteSpace($BenchmarkRunId)) {
                if($BenchmarkRunId -notmatch '^[A-Za-z0-9_.-]{1,64}$'){throw 'BenchmarkRunId must be a short safe identifier.'}
                $runSuffix="-$BenchmarkRunId"
            }
            $cursor=Join-Path $stateRoot "benchmark-$Source$runSuffix.cursor.json"
            $arguments=@('-m','app.telemetry.sustained_benchmark','--source',$Source,'--log-file',$LogPath,'--api-url',$apiOrigin,'--sensor-id',$SensorId,'--cursor-file',$cursor,'--duration-seconds',"$DurationSeconds",'--repetitions',"$Repetitions",'--poll-seconds',"$PollSeconds",'--output',(Join-Path $stateRoot "benchmark-$Source$runSuffix.json"))
            if ($PSBoundParameters.ContainsKey('MaxEvents')) { $arguments += @('--max-events',"$MaxEvents") }
            if ($StartAtEnd) { $arguments += '--start-at-end' }
            $backend=Get-Meta; $backendEntry=@($backend.processes | Where-Object name -eq 'backend' | Select-Object -First 1)
            if ($backendEntry.Count -gt 0 -and (Test-TrackedProcess $backendEntry[0])) { $arguments += @('--backend-pid',"$($backendEntry[0].pid)") }
            & $python @arguments
            if ($LASTEXITCODE -ne 0) { throw 'Sustained benchmark reported one or more adapter errors.' }
            Write-Host 'Benchmark result is stored outside the repository under the DAHIN local state directory.'
        } finally { $env:HONEYPOT_TELEMETRY_INGEST_TOKEN=$oldIngest; $env:HONEYPOT_API_READ_TOKEN=$oldRead; $env:PYTHONPATH=$oldPath }
        break
    }
    'demo' {
        $runtime=Get-RuntimeRoot; $python=Get-PythonExe
        $env:PYTHONPATH=Get-PythonPath "$runtime\backend;$runtime"
        & $python -m app.network.live_demo
        if ($LASTEXITCODE -ne 0) { throw 'Local signed-node demo failed.' }; break
    }
}
