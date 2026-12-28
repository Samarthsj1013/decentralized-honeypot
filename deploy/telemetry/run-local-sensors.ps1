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
function Send-SensorIngestionFailure([string]$Name,[string]$SensorId,[string]$ErrorCode) {
    try {
        $body=@{source_system=$Name;sensor_id=$SensorId;status='failed';error_code=$ErrorCode}|ConvertTo-Json -Compress
        Invoke-RestMethod -Method Post -Uri "$($ApiUrl.TrimEnd('/'))/api/v1/telemetry/sensors/ingestion-failure" `
            -Headers @{Authorization="Bearer $token"} -ContentType 'application/json' -Body $body -TimeoutSec 5 | Out-Null
        Write-Warning "ingestion source=$Name sensor=$SensorId status=failed code=$ErrorCode"
    } catch {
        Write-Warning "ingestion failure status unavailable for source=$Name sensor=$SensorId; no raw event content was sent"
    }
}
function Get-FilePrefixHash([string]$Path,[int]$Length) {
    $stream=[IO.File]::OpenRead($Path)
    try {
        $buffer=New-Object byte[] $Length
        $read=$stream.Read($buffer,0,$Length)
        $sha=[Security.Cryptography.SHA256]::Create()
        try { return ([BitConverter]::ToString($sha.ComputeHash($buffer,0,$read))).Replace('-','').ToLowerInvariant() }
        finally { $sha.Dispose() }
    } finally { $stream.Dispose() }
}
function Save-ContainerSnapshot([string]$Container,[string]$Inside,[string]$Destination,[string]$ArchiveDirectory) {
    $directory=Split-Path -Parent $Destination
    New-Item -ItemType Directory -Path $directory -Force | Out-Null
    $staging=Join-Path $directory ('.snapshot-'+[guid]::NewGuid().ToString('N'))
    $preserved=$null
    try {
        $null=& docker cp "${Container}:$Inside" $staging 2>&1
        if($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $staging -PathType Leaf)){throw 'container sensor log not ready'}
        if(Test-Path -LiteralPath $Destination -PathType Leaf){
            $oldSize=(Get-Item -LiteralPath $Destination).Length
            $newSize=(Get-Item -LiteralPath $staging).Length
            $prefixLength=[Math]::Min($oldSize,4096)
            $samePrefix=$newSize -ge $prefixLength -and (Get-FilePrefixHash $Destination $prefixLength) -eq (Get-FilePrefixHash $staging $prefixLength)
            if(-not $samePrefix){
                New-Item -ItemType Directory -Path $ArchiveDirectory -Force | Out-Null
                $stamp=[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffffffZ')
                $preserved=Join-Path $ArchiveDirectory (([IO.Path]::GetFileNameWithoutExtension($Destination))+'.snapshot-'+$stamp+'-'+[guid]::NewGuid().ToString('N')+'.json')
                Copy-Item -LiteralPath $Destination -Destination $preserved
                Write-Warning "Preserved replaced sensor snapshot for replay: $preserved"
            }
        }
        Move-Item -LiteralPath $staging -Destination $Destination -Force
        return $preserved
    } catch {
        if(Test-Path -LiteralPath $staging){Remove-Item -LiteralPath $staging -Force -ErrorAction SilentlyContinue}
        throw
    }
}
function Get-CowrieRotatedLogPaths([string]$Container,[string]$CurrentPath) {
    if($CurrentPath -notmatch '^/[A-Za-z0-9_./-]+/cowrie\.json$' -or $CurrentPath.Contains('/../')){
        throw 'Cowrie log path is outside the supported bounded file pattern.'
    }
    $directory=[IO.Path]::GetDirectoryName($CurrentPath.Replace('/','\')).Replace('\','/')
    # The hardened Cowrie image does not include find/stat. Use its existing
    # isolated Python runtime only for a bounded directory listing; no log
    # contents are opened or interpreted here.
    $listingCode="import os,sys; d=sys.argv[1]; p='cowrie.json.'; [print(os.path.join(d,e.name)) for e in os.scandir(d) if e.name.startswith(p) and e.is_file(follow_symlinks=False)]"
    $paths=@(& docker exec $Container /cowrie/cowrie-env/bin/python3 -c $listingCode $directory 2>$null)
    if($LASTEXITCODE -ne 0){throw 'Could not enumerate Cowrie rotated logs; refusing to replace the active snapshot.'}
    $prefix=$directory.TrimEnd('/')+'/cowrie.json.'
    return @($paths | Where-Object { $_.StartsWith($prefix,[StringComparison]::Ordinal) -and $_ -match '^/[A-Za-z0-9_./-]+$' -and -not $_.Contains('/../') } | Sort-Object)
}
function Get-AdjacentRotatedLogPaths([string]$Container,[string]$CurrentPath) {
    if($CurrentPath -notmatch '^/[A-Za-z0-9_./-]+$' -or $CurrentPath.Contains('/../')){
        throw 'Sensor log path is outside the supported bounded file pattern.'
    }
    $directory=$CurrentPath.Substring(0,$CurrentPath.LastIndexOf('/'))
    $name=$CurrentPath.Substring($CurrentPath.LastIndexOf('/')+1)
    $paths=@(& docker exec $Container find $directory -maxdepth 1 -type f -name ($name+'.*') -print 2>$null)
    if($LASTEXITCODE -ne 0){throw 'Could not enumerate rotated sensor logs; refusing to replace the active snapshot.'}
    $prefix=$directory.TrimEnd('/')+'/'+$name+'.'
    return @($paths | Where-Object { $_.StartsWith($prefix,[StringComparison]::Ordinal) -and $_ -match '^/[A-Za-z0-9_./-]+$' -and -not $_.Contains('/../') } | Sort-Object)
}
function Save-RotatedContainerLogs([string]$Container,[string[]]$RemotePaths,[string]$DestinationDirectory,[string]$NamePrefix,[string]$Extension,[string]$ArchiveDirectory) {
    New-Item -ItemType Directory -Path $DestinationDirectory -Force | Out-Null
    foreach($remotePath in $RemotePaths){
        $sha=[Security.Cryptography.SHA256]::Create()
        try { $key=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($remotePath)))).Replace('-','').Substring(0,16).ToLowerInvariant() }
        finally { $sha.Dispose() }
        $destination=Join-Path $DestinationDirectory ($NamePrefix+'-'+$key+'.snapshot.'+$Extension)
        $null=Save-ContainerSnapshot $Container $remotePath $destination $ArchiveDirectory
    }
}
function Get-ZeekLogPaths([string]$Container,[string]$FallbackPath) {
    $paths=@(& docker exec $Container find /logs -mindepth 2 -maxdepth 2 -type f -name conn.log 2>$null)
    if($LASTEXITCODE -eq 0){
        $valid=@($paths|Where-Object {$_ -match '^/logs/run-[0-9]{8}T[0-9]{6}Z/conn\.log$'}|Sort-Object)
        if($valid.Count -gt 0){return $valid}
    }
    # Backward-compatible fallback for the first sensor layout.
    return @($FallbackPath)
}

Write-Host "Local sensor forwarding active; API=$($parsedApi.GetLeftPart('Authority')); data=$dataPath; Ctrl+C stops this collector."
try {
    while ($true) {
        foreach ($source in $sources) {
            $logPath = $source.log
            $cursorPath = Join-Path $dataPath $source.cursor
            $recoveryFiles = @()
            $priorSnapshotRecovered = $false
            if (-not [string]::IsNullOrWhiteSpace($source.container)) {
                $relativeLog=if($source.name -eq 'zeek'){'zeek\conn.log'}else{'suricata\eve.json'}
                $logPath=Join-Path $dataPath $relativeLog
                $containerLog=$source.inside
                $recoveryDirectory=Join-Path $dataPath ($source.name+'-recovery')
                $rotatedDirectory=Join-Path $dataPath ($source.name+'-rotated')
                $preserved=$null
                try {
                    if($source.name -eq 'zeek'){
                        $zeekPaths=@(Get-ZeekLogPaths $source.container $source.inside)
                        if($zeekPaths.Count -gt 1){
                            $older=@($zeekPaths[0..($zeekPaths.Count-2)])
                            Save-RotatedContainerLogs -Container $source.container -RemotePaths $older -DestinationDirectory $rotatedDirectory -NamePrefix 'zeek-run' -Extension 'log' -ArchiveDirectory $recoveryDirectory
                        }
                        $containerLog=[string]$zeekPaths[-1]
                        if($containerLog -match '^/logs/(run-[0-9]{8}T[0-9]{6}Z)/conn\.log$'){$cursorPath=Join-Path $dataPath ("zeek-"+$Matches[1]+'.cursor.json')}
                    } elseif($source.name -eq 'suricata') {
                        $suricataRotations=@(Get-AdjacentRotatedLogPaths $source.container $source.inside)
                        Save-RotatedContainerLogs -Container $source.container -RemotePaths $suricataRotations -DestinationDirectory $rotatedDirectory -NamePrefix 'suricata-eve' -Extension 'json' -ArchiveDirectory $recoveryDirectory
                    }
                    $preserved=Save-ContainerSnapshot $source.container $containerLog $logPath $recoveryDirectory
                    foreach($folder in @($recoveryDirectory,$rotatedDirectory)){
                        if(Test-Path -LiteralPath $folder -PathType Container){
                            $recoveryFiles += @(Get-ChildItem -LiteralPath $folder -File | Where-Object { $_.Extension -in @('.json','.log') } | Sort-Object Name | ForEach-Object { $_.FullName })
                        }
                    }
                    $priorSnapshotRecovered=$null -ne $preserved
                }
                catch {
                    Write-Warning "Sensor log snapshot unavailable for $($source.name); its cursor is unchanged."
                    Send-SensorIngestionFailure $source.name $source.id 'source_snapshot_unavailable'
                    continue
                }
            }
            if ($source.name -eq 'cowrie') {
                $logPath = Join-Path $dataPath 'cowrie.json'
                try {
                    $rotatedDirectory=Join-Path $dataPath 'cowrie-rotated'
                    New-Item -ItemType Directory -Path $rotatedDirectory -Force | Out-Null
                    $sourceRotations=@(Get-CowrieRotatedLogPaths $CowrieContainer $CowrieLogPath)
                    $rotationRecovery=Join-Path $dataPath 'cowrie-recovery'
                    Save-RotatedContainerLogs -Container $CowrieContainer -RemotePaths $sourceRotations -DestinationDirectory $rotatedDirectory -NamePrefix 'cowrie-log' -Extension 'json' -ArchiveDirectory $rotationRecovery
                    $preserved=Save-ContainerSnapshot $CowrieContainer $CowrieLogPath $logPath (Join-Path $dataPath 'cowrie-recovery')
                    $recoveryFiles=@()
                    foreach($folder in @((Join-Path $dataPath 'cowrie-recovery'),$rotatedDirectory)){
                        if(Test-Path -LiteralPath $folder -PathType Container){
                            $recoveryFiles += @(Get-ChildItem -LiteralPath $folder -File | Where-Object { $_.Extension -eq '.json' } | Sort-Object Name | ForEach-Object { $_.FullName })
                        }
                    }
                    $priorSnapshotRecovered=$null -ne $preserved
                } catch {
                    Write-Warning "Cowrie snapshot or rotation archive unavailable; refusing to replace/advance its cursor: $($_.Exception.GetType().Name)"
                    Send-SensorIngestionFailure 'cowrie' $source.id 'source_snapshot_unavailable'
                    continue
                }
            }
            if (-not (Test-Path -LiteralPath $logPath -PathType Leaf)) {
                Write-Warning "Sensor log not available for $($source.name); it will be retried."
                Send-SensorIngestionFailure $source.name $source.id 'source_snapshot_unavailable'
                continue
            }
            $arguments = @('-m', $source.module, '--log-file', $logPath, '--api-url', $ApiUrl,
                '--sensor-id', $source.id, '--token-env', $envName, '--cursor-file', $cursorPath)
            foreach($recoveryFile in $recoveryFiles){$arguments += @('--rotated-log-file',$recoveryFile)}
            if($priorSnapshotRecovered){$arguments += '--prior-snapshot-recovered'}
            if($source.name -eq 'cowrie'){$arguments += '--skip-heartbeat'}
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
                $failureCode=if($exitCode -eq 3){'backend_unavailable'}else{'adapter_failure'}
                Send-SensorIngestionFailure $source.name $source.id $failureCode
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
