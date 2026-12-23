param(
    [Parameter(Mandatory = $true)][string]$ApiUrl,
    [Parameter(Mandatory = $true)][string]$SensorTokenEnvironmentVariable,
    [string]$CowrieContainer = 'honeypot-cowrie',
    [string]$CowrieLogPath = '/cowrie/cowrie-git/var/log/cowrie/cowrie.json',
    [string]$CowrieSensorId = 'cowrie-local-01',
    [string]$ZeekLogPath,
    [string]$ZeekContainer,
    [string]$ZeekContainerLogPath = '/logs/conn.log',
    [string]$ZeekSensorId = 'zeek-local-01',
    [string]$SuricataEvePath,
    [string]$SuricataContainer,
    [string]$SuricataContainerLogPath = '/var/log/suricata/eve.json',
    [string]$SuricataSensorId = 'suricata-local-01',
    [string]$DataDirectory = (Join-Path $env:LOCALAPPDATA 'DAHIN\Telemetry'),
    [ValidateRange(1, 60)][int]$PollSeconds = 3,
    [switch]$CowrieStartAtEnd,
    [switch]$StartCowrie,
    [switch]$StopCowrieOnExit
)

$ErrorActionPreference = 'Stop'
$parsedApi = [Uri]$ApiUrl
if (($parsedApi.Scheme -ne 'http' -and $parsedApi.Scheme -ne 'https') -or -not $parsedApi.IsLoopback) {
    throw 'This local orchestrator only permits a loopback telemetry API URL.'
}
$token = [Environment]::GetEnvironmentVariable($SensorTokenEnvironmentVariable)
if ([string]::IsNullOrWhiteSpace($token) -or [Text.Encoding]::UTF8.GetByteCount($token) -lt 32) {
    throw "Environment variable $SensorTokenEnvironmentVariable must contain a telemetry token of at least 32 bytes."
}
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$dataPath = [IO.Path]::GetFullPath($DataDirectory)
if ($dataPath.Equals($repoRoot, [StringComparison]::OrdinalIgnoreCase) -or
    $dataPath.StartsWith($repoRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Cursor and sensor snapshot data must be outside the repository.'
}
$createdDataFolder = -not (Test-Path -LiteralPath $dataPath -PathType Container)
New-Item -ItemType Directory -Path $dataPath -Force | Out-Null
$identity = [Security.Principal.WindowsIdentity]::GetCurrent().User

# Keep cursor/snapshot data private to this Windows user and protect it from
# inherited broad folder permissions. Raw logs are never copied into Git.
if ($createdDataFolder) {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'
    )
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $dataPath -AclObject $acl
} else {
    $item = Get-Item -LiteralPath $dataPath -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Sensor data directory may not be a reparse point.'
    }
    $allowedSids = @($identity.Value, 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-0')
    $existingAcl = Get-Acl -LiteralPath $dataPath
    foreach ($accessRule in $existingAcl.Access) {
        if ($accessRule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        try {
            $ruleSid = $accessRule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        } catch {
            throw 'Could not verify sensor data directory access rules; choose a new private data directory.'
        }
        if ($ruleSid -notin $allowedSids) {
            throw 'Sensor data directory has an unapproved access rule; choose a new private directory. Existing ACLs were not changed.'
        }
    }
}

$python = Join-Path $repoRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python)) { $python = (Get-Command python).Source }
$env:PYTHONPATH = "$repoRoot\backend;$repoRoot"
$envName = $SensorTokenEnvironmentVariable
$sources = @(
    @{ name = 'cowrie'; id = $CowrieSensorId; log = $null; cursor = 'cowrie.cursor.json'; module = 'app.telemetry.cowrie_cli' },
    @{ name = 'zeek'; id = $ZeekSensorId; log = $ZeekLogPath; container = $ZeekContainer; inside = $ZeekContainerLogPath; cursor = 'zeek.cursor.json'; module = 'app.telemetry.zeek_cli' },
    @{ name = 'suricata'; id = $SuricataSensorId; log = $SuricataEvePath; container = $SuricataContainer; inside = $SuricataContainerLogPath; cursor = 'suricata.cursor.json'; module = 'app.telemetry.suricata_cli' }
)
$sources = @($sources | Where-Object { $_.name -eq 'cowrie' -or -not [string]::IsNullOrWhiteSpace($_.log) -or -not [string]::IsNullOrWhiteSpace($_.container) })
if ($StartCowrie) {
    try {
        $null = & docker compose -f (Join-Path $repoRoot 'deploy\cowrie\compose.yaml') up -d 2>&1
        if ($LASTEXITCODE -ne 0) { throw 'docker compose returned a nonzero exit code' }
    } catch {
        throw 'Cowrie Compose startup was unavailable. Check Docker Desktop access in this Windows user session.'
    }
}

function Send-SensorHeartbeat([string]$Name, [string]$SensorId) {
    try {
        $body = @{ source_system = $Name; sensor_id = $SensorId } | ConvertTo-Json -Compress
        Invoke-RestMethod -Method Post -Uri "$($ApiUrl.TrimEnd('/'))/api/v1/telemetry/sensors/heartbeat" `
            -Headers @{ Authorization = "Bearer $token" } -ContentType 'application/json' `
            -Body $body -TimeoutSec 5 | Out-Null
        Write-Host "heartbeat source=$Name sensor=$SensorId status=accepted"
    } catch {
        Write-Warning "heartbeat source=$Name sensor=$SensorId unavailable; the persistent event cursor is unchanged"
    }
}
function Save-ContainerSnapshot([string]$Container,[string]$Inside,[string]$Destination) {
    $directory=Split-Path -Parent $Destination
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    $staging=Join-Path $directory ('.snapshot-'+[guid]::NewGuid().ToString('N'))
    try {
        $null=& docker cp "${Container}:$Inside" $staging 2>&1
        if($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $staging -PathType Leaf)){throw 'container sensor log not ready'}
        Move-Item -LiteralPath $staging -Destination $Destination -Force
    } catch {
        if(Test-Path -LiteralPath $staging){Remove-Item -LiteralPath $staging -Force -ErrorAction SilentlyContinue}
        throw
    }
}
function Get-LatestZeekLogPath([string]$Container,[string]$FallbackPath) {
    $paths=@(& docker exec $Container find /logs -mindepth 2 -maxdepth 2 -type f -name conn.log 2>$null)
    if($LASTEXITCODE -eq 0){
        $latest=@($paths|Where-Object {$_ -match '^/logs/run-[0-9]{8}T[0-9]{6}Z/conn\.log$'}|Sort-Object -Descending|Select-Object -First 1)
        if($latest.Count -gt 0){return [string]$latest[0]}
    }
    # Backward-compatible fallback for the first sensor layout.
    return $FallbackPath
}

Write-Host "Local sensor forwarding active; API=$($parsedApi.GetLeftPart('Authority')); data=$dataPath; Ctrl+C stops this collector."
try {
    while ($true) {
        foreach ($source in $sources) {
            $logPath = $source.log
            $cursorPath = Join-Path $dataPath $source.cursor
            if (-not [string]::IsNullOrWhiteSpace($source.container)) {
                $relativeLog=if($source.name -eq 'zeek'){'zeek\conn.log'}else{'suricata\eve.json'}
                $logPath=Join-Path $dataPath $relativeLog
                $containerLog=$source.inside
                if($source.name -eq 'zeek'){
                    $containerLog=Get-LatestZeekLogPath $source.container $source.inside
                    if($containerLog -match '^/logs/(run-[0-9]{8}T[0-9]{6}Z)/conn\.log$'){$cursorPath=Join-Path $dataPath ("zeek-"+$Matches[1]+'.cursor.json')}
                }
                try { Save-ContainerSnapshot $source.container $containerLog $logPath }
                catch { Write-Warning "Sensor log snapshot unavailable for $($source.name); its cursor is unchanged."; continue }
            }
            if ($source.name -eq 'cowrie') {
                $logPath = Join-Path $dataPath 'cowrie.json'
                # A unique staging name avoids deleting or reusing any previous
                # snapshot if a prior collector was interrupted.
                $nextPath = Join-Path $dataPath ('cowrie.' + [guid]::NewGuid().ToString('N') + '.next.json')
                $copySucceeded = $false
                try {
                    $null = & docker cp "${CowrieContainer}:$CowrieLogPath" $nextPath 2>&1
                    $copySucceeded = $LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $nextPath -PathType Leaf)
                } catch {
                    $copySucceeded = $false
                }
                if (-not $copySucceeded) {
                    Write-Warning 'Cowrie log snapshot unavailable; retrying without changing its cursor.'
                    if (Test-Path -LiteralPath $nextPath -PathType Leaf) {
                        Remove-Item -LiteralPath $nextPath -Force -ErrorAction SilentlyContinue
                    }
                    continue
                }
                try {
                    Move-Item -LiteralPath $nextPath -Destination $logPath -Force
                } catch {
                    Write-Warning 'Cowrie snapshot could not be installed; retrying without changing its cursor.'
                    if (Test-Path -LiteralPath $nextPath -PathType Leaf) {
                        Remove-Item -LiteralPath $nextPath -Force -ErrorAction SilentlyContinue
                    }
                    continue
                }
            }
            if (-not (Test-Path -LiteralPath $logPath -PathType Leaf)) {
                Write-Warning "Sensor log not available for $($source.name); it will be retried."
                continue
            }
            $arguments = @('-m', $source.module, '--log-file', $logPath, '--api-url', $ApiUrl,
                '--sensor-id', $source.id, '--token-env', $envName, '--cursor-file', $cursorPath)
            if ($source.name -eq 'cowrie' -and $CowrieStartAtEnd -and -not (Test-Path -LiteralPath $cursorPath)) {
                $arguments += '--start-at-end'
            }
            # Windows PowerShell 5.1 promotes native stderr into an error
            # record. A transient API outage would therefore terminate this
            # long-running collector under Stop preference before its cursor
            # retry loop could run. Capture the adapter's actual exit code and
            # keep stderr as retry diagnostics instead of a terminating error.
            $previousErrorAction = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                $output = & $python @arguments 2>&1
                $exitCode = $LASTEXITCODE
            } finally {
                $ErrorActionPreference = $previousErrorAction
            }
            if ($output) { $output | ForEach-Object { Write-Host "[$($source.name)] $_" } }
            if ($exitCode -ne 0) {
                Write-Warning "Adapter $($source.name) returned $exitCode. Cursor-based retry remains enabled; inspect any malformed-record error before repairing source logs."
            } else {
                Send-SensorHeartbeat $source.name $source.id
            }
        }
        Start-Sleep -Seconds $PollSeconds
    }
} finally {
    if ($StopCowrieOnExit) {
        & docker compose -f (Join-Path $repoRoot 'deploy\cowrie\compose.yaml') stop cowrie | Out-Null
        Write-Host 'Cowrie stopped without removing its data volume.'
    }
}
