# Local DAHIN Real-Time Demonstration Guide

This guide is for a controlled Windows loopback lab, not public deployment.
Cowrie remains the only live sensor demonstrated here. Zeek and Suricata
adapters have fixture coverage but were not run as live sensors.

## Prerequisites

- Windows PowerShell, Python 3.12 and the repository `.venv` dependencies.
- Docker Desktop/Engine accessible to the current user.
- Existing `deploy/cowrie/compose.yaml`; keep its bind address loopback-only.
- Ports 8000 and 5173 free. Never expose the SSH port to a public interface.
- Do not use project-local production databases or signing keys for tests.

## Terminal 1: model and backend

From the repository root, create a fresh source-only runtime copy. It fails if
the destination exists and excludes operational SQLite files, signing keys,
backups, environment files, logs, and generated artifacts. The application
will write its SQLite stores and checkpoint key only inside this copy. Do not
launch the backend from the repository checkout for this demo.

```powershell
$repoRoot = (Get-Location).Path
$prepareOutput = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File `
  (Join-Path $repoRoot 'deploy\realtime\prepare-local-copy.ps1')
if ($LASTEXITCODE -ne 0) { throw 'Isolated runtime preparation failed.' }
$sourceLine = $prepareOutput | Where-Object { $_ -like 'isolated_source=*' } | Select-Object -First 1
$runtimeRoot = $sourceLine.Substring('isolated_source='.Length)
if (-not $runtimeRoot) { throw 'Could not resolve the isolated runtime path.' }
$python = Join-Path $repoRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $python)) { $python = 'python' }
$env:PYTHONPATH = "$runtimeRoot\backend;$runtimeRoot"
$profileModel = Join-Path $runtimeRoot 'experiments\results\attacker_profile_models.joblib'
if (-not (Test-Path -LiteralPath $profileModel)) {
  New-Item -ItemType Directory -Path (Split-Path -Parent $profileModel) -Force | Out-Null
  & $python -m app.profiling.models_ml `
    --output $profileModel `
    --dataset-output (Join-Path (Split-Path -Parent $profileModel) 'attacker_profile_synthetic.csv') `
    --samples-per-category 80 --seed 2026
  if ($LASTEXITCODE -ne 0) { throw 'Synthetic profile model generation failed.' }
}
```

Treat Joblib artifacts as trusted executable model files. Generate distinct
local tokens in an ACL-restricted temp directory using the procedure in
`FINAL_DEMO_GUIDE.md`; load them into this terminal's environment without
printing their values. Do not pass secrets through Vite variables.

```powershell
$env:HONEYPOT_ENV = 'development'
$env:HONEYPOT_API_READ_TOKEN = (Get-Content -LiteralPath $readFile -Raw).Trim()
$env:HONEYPOT_API_ADMIN_TOKEN = (Get-Content -LiteralPath $adminFile -Raw).Trim()
$env:HONEYPOT_TELEMETRY_INGEST_TOKEN = (Get-Content -LiteralPath $ingestFile -Raw).Trim()
$env:HONEYPOT_PROFILE_MODEL_PATH = $profileModel
$env:HONEYPOT_CORS_ORIGINS = 'http://127.0.0.1:5173'
$env:HONEYPOT_LOCAL_DECOY_ENABLED = 'true'
$env:HONEYPOT_LOOPBACK_DECOY_PORT = '8765'
$env:HONEYPOT_AUTO_PROFILE_ENABLED = 'true'
$env:HONEYPOT_AUTO_PROFILE_MIN_EVENTS = '3'
$env:HONEYPOT_AUTO_PROFILE_COOLDOWN_SECONDS = '10'
Push-Location $runtimeRoot
& $python -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
Pop-Location
```

Check `GET /health` and `GET /api/v1/telemetry/analysis`. The latter reports
whether automation is enabled and the latest aggregate analysis status.

## Terminal 2: dashboard

```powershell
Set-Location frontend
npm.cmd install
$env:VITE_PUBLIC_DEMO = 'false'
$env:VITE_API_BASE_URL = 'http://127.0.0.1:8000/api/v1'
npm.cmd run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

Open `http://127.0.0.1:5173`, authenticate using the existing operator
session flow, and keep the dashboard on the live telemetry section. The live
indicator describes the API event stream connection, not sensor health. The
stream is process-local; after reconnect, views refetch from the API.

## Terminal 3: Cowrie and continuous ingestion

The Compose service is bound to loopback by default. Use the existing
container or start it with:

```powershell
$env:COWRIE_BIND_ADDRESS = '127.0.0.1'
$env:COWRIE_SSH_HOST_PORT = '2222'
docker compose -f deploy/cowrie/compose.yaml up -d
docker compose -f deploy/cowrie/compose.yaml ps
```

For controlled synthetic SSH attempts generated inside Cowrie's own network
namespace (invented credentials, no shell, no host commands):

```powershell
Get-Content deploy/cowrie/local_ssh_probe.py -Raw |
  docker exec -i honeypot-cowrie /cowrie/cowrie-env/bin/python3 -
```

Read the ingestion value from the ACL-restricted token file without printing
it, then run the continuous collector. Specify Zeek and Suricata paths only
when authorized sensor processes are actually writing those logs:

```powershell
$env:PYTHONPATH = "$PWD\backend;$PWD"
$env:HONEYPOT_TELEMETRY_INGEST_TOKEN = (Get-Content -LiteralPath $ingestFile -Raw).Trim()
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File `
  '.\deploy\telemetry\run-local-sensors.ps1' `
  -ApiUrl 'http://127.0.0.1:8000' `
  -SensorTokenEnvironmentVariable 'HONEYPOT_TELEMETRY_INGEST_TOKEN' `
  -CowrieSensorId 'cowrie-local-01' -CowrieStartAtEnd `
  -ZeekLogPath 'C:\AuthorizedLab\zeek\conn.log' -ZeekSensorId 'zeek-local-01' `
  -SuricataEvePath 'C:\AuthorizedLab\suricata\eve.json' -SuricataSensorId 'suricata-local-01' `
  -DataDirectory (Join-Path $env:LOCALAPPDATA 'DAHIN\Telemetry') -PollSeconds 3
```

`-CowrieStartAtEnd` creates a fresh cursor and skips existing Cowrie log
records. On a size/prefix change, each adapter archives the old cursor and
starts a new generation at byte zero. It emits a recovery record containing
the previous confirmed offset, archive path, cause, and whether an old-data
gap is possible. A direct CLI replacement without an available prior snapshot
is explicitly marked as a potential unknown gap; the old cursor is retained.
Malformed records and API failures still stop at the failing record without
advancing past it.

The local follower copies the active snapshot to a unique staging file, keeps
the prior snapshot before replacing it, discovers adjacent Cowrie/Suricata
rotations and all available dated Zeek connection logs, and replays archived
files before the active snapshot. Each archived path has a separate persistent
cursor. Exact replays are handled by the existing backend event deduplication.
If enumeration or copying fails, the follower does not replace the active
snapshot. Its authenticated sensor status reports a bounded failure code
separately from the last successful heartbeat; it never sends raw log content
in status reports. Keep the private `%LOCALAPPDATA%\DAHIN\Telemetry` recovery
directories and cursor archives until any reported potential gap is resolved.
Do not delete a cursor to hide an ingestion error. `run-local-sensors.ps1`
never starts packet capture, scans networks, or executes log contents.

## Verification and shutdown

Inspect the authenticated operational endpoints:

```text
GET /api/v1/events
GET /api/v1/telemetry/cowrie/events
GET /api/v1/telemetry/alerts
GET /api/v1/incidents
GET /api/v1/profiles
GET /api/v1/telemetry/analysis
GET /api/v1/ledger/verify
```

Expected alerts may be zero for successful emulated logins. This is preferable
to claiming malicious activity without evidence. Stop the adapter and Vite
with Ctrl+C, stop Uvicorn with Ctrl+C, and run `docker compose -f
deploy/cowrie/compose.yaml down` without `-v` to retain Cowrie logs/volume.

## Optional approved loopback decoy service

This is separate from the local synthetic catalog activation. After a
recommendation has passed evaluation, been approved, and been activated into
the catalog, an administrator can explicitly start the fixed inert loopback
page. The backend must start with `HONEYPOT_LOCAL_DECOY_ENABLED=true` and
`HONEYPOT_LOOPBACK_DECOY_PORT=8765`. The service listens only on
`127.0.0.1`, serves a generic document-portal page, and records a minimal
`read` interaction. It does not serve the generated bundle's dynamic content,
expose a public listener, or change network policy.

```powershell
$headers = @{ Authorization = "Bearer $env:HONEYPOT_API_ADMIN_TOKEN" }
$service = Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8000/api/v1/decoys/deployments/$deploymentId/service/activate" `
  -Headers $headers
Invoke-RestMethod 'http://127.0.0.1:8765/healthz'
Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/decoys/services' -Headers $headers
Invoke-RestMethod -Method Post `
  -Uri 'http://127.0.0.1:8000/api/v1/decoys/services/emergency-shutdown' `
  -Headers $headers
Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8000/api/v1/decoys/deployments/$deploymentId/rollback" `
  -Headers $headers
```

## One-batch telemetry benchmark

Run the benchmark after setting the ingestion token and optional read token.
Use an existing adapter cursor outside the repository. Its event-attempt
accounting and latency samples come from the adapter/API call path; API and
SSE visibility are not browser rendering. It reports one batch, not sustained
load capacity:

```powershell
python -m app.telemetry.benchmark `
  --source cowrie `
  --log-file (Join-Path $env:LOCALAPPDATA 'DAHIN\Telemetry\cowrie.json') `
  --api-url 'http://127.0.0.1:8000' `
  --sensor-id 'cowrie-local-01' `
  --cursor-file (Join-Path $env:LOCALAPPDATA 'DAHIN\Telemetry\benchmark.cursor.json') `
  --backend-pid (Get-NetTCPConnection -LocalPort 8000 -State Listen | Select-Object -First 1 -ExpandProperty OwningProcess)
```

The same command accepts `--source zeek` and a conn.log or `--source
suricata` and an EVE JSONL log when those sensor processes are available.

## Current limits

- The profile model is trained on synthetic labels; no real-world accuracy is
  established. Successful-only Cowrie activity may be classified `unknown`.
- Zeek/Suricata live processes are unavailable. Heartbeat API/storage and UI
  refresh are automated-tested; a heartbeat was sent during the prior
  controlled Cowrie follower run. The sensor status panel has not been
  visually verified in a browser. One small fixture batch was benchmarked;
  sustained event loss, capacity, and browser-render latency remain
  unmeasured.
- Recommendations remain review-gated. Catalog activation does not start a
  listener. A separate admin action may start one fixed, bounded HTTP decoy on
  `127.0.0.1`; that endpoint is health-checked and can be stopped/rolled back.
  It is not an SSH service, container deployment, or network policy.
- Replication sync workers require configured keys/peers and HTTPS remotely;
  there is no consensus, peer discovery, or multi-machine availability claim.
- This setup must remain loopback-only. It is not a production hardening guide.
- The operational app defaults to SQLite files under the project checkout and
  does not provide a universal database-root override. Starting it from the
  original checkout will append to those existing local stores. For an
  isolated demonstration, run it from a disposable source copy; never clear or
  replace the checkout's databases.

## Final verification note (2026-12-04)

The latest source-only backend run completed with **416 passed, 0 failed,
0 skipped, 1 existing Starlette/httpx deprecation warning**. The frontend
reported **31 passed** and the production build succeeded. These automated
results do not replace the remaining live acceptance work: this execution
could not activate a browser window because the browser access host was
unavailable, so the dashboard's rendered layout and live visual refresh were
not verified. An isolated API health request and Vite shell request returned
HTTP 200 only.

The controlled Cowrie probe produced genuine Cowrie log records, and 15 new
records were accepted from an updated log snapshot by the adapter into an
isolated local API. The agent's Docker identity could not read the Docker
Engine named pipe for automated container log copying. Run the documented
follower from the interactive Windows account that owns Docker access to verify
continuous snapshot polling. Zeek/Suricata live sensors, real listener-based
decoy deployment, resource/performance benchmarks, and complete sensor/API
restart recovery remain unverified or unimplemented. See
[`REALTIME_FINAL_ACCEPTANCE.md`](REALTIME_FINAL_ACCEPTANCE.md) for the matrix.
## Current verification notes (2026-12-05)

- `docker context show` returned `desktop-linux`; Docker Engine was version
  29.9.3. The existing Cowrie container had no host-published port. The
  container was left running. Host Zeek/Suricata programs and cached Docker
  images were absent, so those sensors were not started or downloaded.
- When port 5173 is occupied, leave its unknown process alone. Choose another
  free loopback Vite port and configure the backend's exact
  `HONEYPOT_CORS_ORIGINS` to that origin before startup. In this verification
  Vite used `http://127.0.0.1:51831`; do not assume that port remains free.
- Latest sensor follower check used an isolated source copy and temporary
  cursor/data. Three controlled no-shell sessions generated genuine Cowrie
  output. The saved cursor resumed on the same API origin; changing the API
  origin was correctly rejected. Keep the same API URL, sensor ID and log
  identity when resuming a cursor.
- The optional HTTP runtime now renders the selected synthetic bundle asset,
  bounded and HTML-escaped, and records a minimal read. It remains loopback
  only; no SSH listener, container deployment, or policy enforcement exists.
- Chrome and Edge headless failed before rendering due GPU process startup
  errors. Use the manual visual checklist below when running on a desktop
  browser that can render normally; do not infer visual success from HTTP 200.

### Manual browser checklist for the Windows user session

1. Start the isolated API and Vite according to this guide, using a free
   loopback port and matching CORS origin. Open the resulting local Vite URL
   in regular Chrome and sign in with the temporary admin token from the
   restricted local token file.
2. Confirm `Telemetry & alerts`, `Cowrie activity`, `Incidents`, `Sensor
   heartbeat`, and `Attacker behavior profiles` load. Empty alert/incident
   states are valid when no matching evidence exists.
3. Run the existing Cowrie probe inside the already-running container and
   wait for the follower to advance its cursor. Confirm the Cowrie panel and
   live feed refresh without reloading the page.
4. In DevTools Network, confirm requests target only the configured loopback
   API origin and expected `/api/v1` routes. In Console, note any errors.
   Verify the admin token is not in local/session storage or frontend assets.
5. Stop Vite/API and the follower with Ctrl+C. Do not stop/remove the existing
   Cowrie volume unless you intentionally started a new service and have
   verified it contains no needed logs.

### Recheck prerequisites (2026-12-22)

The current Codex Windows execution context selected Docker context
`desktop-linux`, but `docker info` failed because the
`npipe:////./pipe/dockerDesktopLinuxEngine` pipe was absent. No images or
containers could be inspected; host `zeek` and `suricata` executables were
also unavailable. To retry from the interactive Windows user session after
Docker Desktop reports Engine running:

```powershell
docker context show
docker info --format 'Docker Engine {{.ServerVersion}}'
$env:COWRIE_BIND_ADDRESS = '127.0.0.1'
$env:COWRIE_SSH_HOST_PORT = '2222'
docker compose -f deploy/cowrie/compose.yaml up -d
docker compose -f deploy/cowrie/compose.yaml ps
```

Keep the existing API and follower steps above unchanged. `up -d` does not
publish SSH beyond the Compose loopback mapping; do not edit that mapping to
expose it publicly. When done, use `docker compose -f
deploy/cowrie/compose.yaml stop cowrie` to stop the service without removing
its named volume. Zeek and Suricata still require an authorized isolated lab
with the appropriate sensor executables and packet visibility; no image was
downloaded and no substitute fixture should be described as live sensor
evidence.

The browser helper inventory currently reports `The browser access host is
unavailable`. The previously observed Chromium GPU startup failures remain
the only render attempt; this historical 2026-12-22 browser state was later
superseded by the Playwright run recorded below.

## Unified Windows manager and final browser run

From the repository root, run one lifecycle command at a time. Script policy is
scoped to the launched PowerShell process; no machine policy is changed. Setup
creates a fresh backend source copy and a user-restricted local configuration
under `%LOCALAPPDATA%\DAHIN\Realtime`. `-FreshRuntime` creates another
non-overwriting copy and keeps old local runtime data. Tokens are generated
locally and are never printed by the manager or written into the repository.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 setup -FreshRuntime
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 start -Mode core
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 status
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 verify
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 logs
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 stop
```

The dashboard is `http://127.0.0.1:5173`; backend health is
`http://127.0.0.1:8000/health`. The login token remains in the ACL-restricted
local configuration file. Use it only in the same Windows user session; the
manager does not print it. The API database is created only inside the copied
runtime's `backend\data` directory.

`core` means API and dashboard only. Full mode can start Cowrie and the
existing follower and/or follow explicitly provided Zeek and Suricata log
paths. It does not install or start packet capture for those tools.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 start `
  -Mode full -StartCowrie `
  -ZeekLogPath 'C:\AuthorizedLab\zeek\conn.log' `
  -SuricataEvePath 'C:\AuthorizedLab\suricata\eve.json'
```

Only pass log paths from sensor processes already configured inside an
authorized local lab. Cowrie binds to `127.0.0.1:2222`; no service binds
publicly. Peer synchronization is separately opt-in and requires a reviewed
configuration file outside the repository:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 start `
  -Mode full -EnablePeerSync -PeerConfigPath 'C:\DAHIN-private\node-config.json'
```

The manager tracks PIDs with executable path and start time, checks loopback
listener ownership, refuses occupied untracked API/UI ports, and stops only a
process whose identity still matches. It does not remove databases, logs,
cursors, keys, or Docker volumes. `stop` stops Cowrie only if this manager
started it. `backend-restart` restarts only the API while leaving the UI and
sensor processes running.

### Browser and acceptance runner

The Playwright runner authenticates to the operational dashboard, checks the
telemetry, sensor, Cowrie, incident, and profile panels, submits one fresh
low-severity normalized test event, measures API-acceptance-to-SSE-DOM
observation, checks loopback-only browser requests, exercises mobile navigation
and horizontal overflow, and saves desktop/mobile screenshots outside the
repository. The event is API-originated, not sensor-originated. The final local
run rendered all five panels with zero JavaScript/console errors and only
loopback request origins; one event appeared in the feed in **157 ms**.
Unauthenticated session bootstrap 401 and unconfigured optional node dashboard
503 responses are reported separately and are expected in that flow.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin-acceptance.ps1 -RunBrowser
```

Exit code 0 means every requested check passed, 1 means a test failed, and 2
means a prerequisite/check remains blocked or not run. Fixture events are
never counted as live sensor evidence. For the cursor/recovery exercise, use
`scripts\sensor-recovery.ps1` with all three genuine sensor log paths. Generate
benign activity during the recovery window. It restarts only the manager-owned
API when `-RestartBackend` is selected, requires new bytes for a recovery pass,
and checks an immediate replay with the persistent cursor. No log growth is
reported as blocked.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\sensor-recovery.ps1 `
  -CowrieLogPath 'C:\AuthorizedLab\cowrie.json' `
  -ZeekLogPath 'C:\AuthorizedLab\zeek\conn.log' `
  -SuricataEvePath 'C:\AuthorizedLab\suricata\eve.json' `
  -RecoveryWindowSeconds 30 -RestartBackend
```

### Sustained benchmark

The cursor-based benchmark reports actual adapter counts, event loss using the
records-seen denominator, wall-time throughput, median/p95 API/SSE samples,
and available backend CPU/RSS samples. It does not generate traffic, attest
sensor provenance, measure browser rendering, or infer performance from empty
windows. Supply an operator-identified live log:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 benchmark `
  -Source zeek -LogPath 'C:\AuthorizedLab\zeek\conn.log' -SensorId 'zeek-lab-01' `
  -DurationSeconds 120 -Repetitions 3 -MaxEvents 500
```

Docker Engine was unavailable to this execution identity at
`npipe:////./pipe/docker_engine`, and no Zeek/Suricata executable was found.
Live Zeek/Suricata, their sensor-wide restart evidence, and sustained live
sensor measurements remain unverified; the scripts do not convert fixture
ingestion into a live pass.

## Current isolated sensor acceptance (2026-12-23)

The previous paragraph is a historical run note. Docker was subsequently
available through the approved Windows execution context. Cowrie
(`honeypot-cowrie`) and the Zeek/Suricata sidecars ran in an isolated shared
network namespace; the two sidecars captured loopback traffic only. Log
volumes were retained through restarts. To reproduce from the repository root
(only where the existing deployment state is intended and local ports are
available):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 setup
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 start `
  -Mode full -StartCowrie -StartSensorLab -RunSensorProbe `
  -ZeekLogPath (Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime\sensor-logs\zeek\conn.log') `
  -SuricataEvePath (Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime\sensor-logs\suricata\eve.json')
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 status
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin-acceptance.ps1 `
  -FullSensors -RunBrowser -RunBenchmark -RunRecovery `
  -BenchmarkDurationSeconds 30 -RecoveryWindowSeconds 10
```

The acceptance command leaves pre-existing manager-owned services running.
After the user has finished using the local demo, `scripts\dahin.ps1 stop`
stops only matching manager-owned processes and sidecars and preserves all
stores/cursors/logs. On 2026-12-23 the run completed with 17 PASS, 0 FAIL,
0 BLOCKED, 3 NOT RUN. The remaining NOT RUN items were live peer-process
recovery (no node configuration), activation of the operator's running decoy
policy, and shutdown of pre-existing services. Signed peer exchange and
loopback decoy health/rollback were covered in the source-only backend tests.
See `REALTIME_BENCHMARK_REPORT.md` for measured results and limitations.

## Final closure verification (2026-12-24)

The three omitted operator checks above have now been run separately and
passed: a four-process peer recovery demonstration, an approved loopback
decoy lifecycle through the running operator API, and manager setup/start/
health/verification/stop in an isolated temporary state root on alternate
loopback ports. Existing manager services and sensor containers remained
running. See `REALTIME_FINAL_ACCEPTANCE.md` for exact evidence.

For a controlled five-minute Cowrie benchmark, keep the normal follower
running, create a unique benchmark run ID and cursor, start at the log tail,
and generate only the documented in-container no-shell probe during the
window. The final run observed 255 records with 65 accepted and 190
confirmed duplicates; CPU/RSS and latency results are in
`REALTIME_BENCHMARK_REPORT.md`. Do not use the benchmark to claim production
capacity. Shutdown remains the manager `stop` command; it stops only tracked
services and retains logs, cursors, databases, keys, and Docker volumes.

## Cowrie rotation recovery verification (2026-12-28)

The follower now preserves a replaced active snapshot before installing its
replacement, and replays preserved/rotated files before the new active
snapshot. The initial implementation attempted `docker exec find`; the
hardened Cowrie image has no `find` or `stat` executable, so snapshot
acquisition failed despite a healthy sensor and Docker Engine. The corrected
enumerator uses the Python runtime already present in the container for a
bounded direct-child filename listing; log contents are not executed.

In this local state, an active Cowrie snapshot/cursor was 42,696 bytes while
the current active sensor log was 8,540 bytes. The old snapshot was preserved,
six available rotated generations were retained, and the 845,178-byte
generation was replayed. The active snapshot plus seven archived snapshots
later had 8/8 cursors caught up to their source sizes, with no potential
unrecovered gap reported. After collector restart, the same persistent cursors
resumed. No original cursor, raw log, database, key, or Docker volume was
deleted or reset.

A controlled three-session, no-shell Cowrie probe produced 15 newly accepted
events in a before/after API event-ID comparison. An authenticated Playwright
run observed fresh Cowrie updates in the dashboard after the archived backlog
drained: telemetry, sensor, Cowrie, incident, and profile panels rendered;
there were zero console errors and only loopback UI/API request origins. Three
source-timestamp-to-dashboard samples had a 12,273 ms median and 19,300 ms
nearest-rank p95. This includes follower and UI polling, assumes synchronized
local clocks, and is not an SLO.

All three sensor containers were running and authenticated sensor state
reported Cowrie, Zeek, and Suricata ingestion healthy. The isolated ledger was
valid with 2,627 entries after controlled probes. Cowrie retained seven
historical failure reports from the pre-fix attempts; current ingestion was
healthy. These are local loopback results, not WAN exposure, unattended
supervision, detection-quality, or production-readiness evidence.
