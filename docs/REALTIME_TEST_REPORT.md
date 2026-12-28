# DAHIN Real-Time Verification Report

## Final live operational acceptance (2026-12-23)

Latest evidence supersedes all earlier environment-blocked statements below.

- Command: `powershell.exe -NoProfile -ExecutionPolicy Bypass -File
  .\scripts\dahin-acceptance.ps1 -FullSensors -RunBrowser -RunBenchmark
  -RunRecovery -BenchmarkDurationSeconds 30 -RecoveryWindowSeconds 10`.
  Result: **17 PASS, 0 FAIL, 0 BLOCKED, 3 NOT RUN**. The three NOT RUN items
  are peer-process restart in an operational peer configuration, live decoy
  activation during acceptance, and stopping services that were already
  running before the test. Peer exchange and loopback decoy lifecycle are
  separately covered by the complete backend suite.
- Sensor/browser: authenticated backend showed fresh post-probe Cowrie,
  Zeek, and Suricata IDs and recent heartbeats. Playwright rendered Telemetry
  & Alerts, Sensor Heartbeat, Cowrie Activity, Incidents, and Attacker
  Behavior Profiles on desktop/mobile; no JS/console errors. Browser request
  origins were the two loopback origins only. Three genuine Cowrie
  sensor-timestamp-to-dashboard-DOM samples measured median **9,217 ms** and
  nearest-rank p95 **13,887 ms**; this assumes synchronized local clocks.
- Restart: all three sensors, backend, and follower restarted; all sources
  produced new IDs, heartbeats recovered, cursors persisted, exact replay
  returned duplicate, and the ledger remained valid. Duration **52.515 s**.
- Benchmark (30 s controlled Cowrie workload): **30** genuine log records
  observed, **1 accepted** by benchmark request, **29 confirmed duplicates**
  already accepted by the normal follower, **0 missing/unaccounted**, measured
  loss **0**, throughput **0.961 records/s**. Ingestion p50/p95
  **30.253/130.705 ms**, API visibility **118.403/230.692 ms**, SSE
  **96.316 ms** from one newly accepted event. Browser render latency was
  measured separately above. CPU/RSS unavailable because `psutil` is not in
  the existing environment; do not infer resource usage.
- Regression: source-only test copy, byte-verified Cowrie/Suricata/Zeek
  fixtures, **444 passed, 0 failed, 0 skipped, 1 warning in 197.49 s**.
  Warning: existing Starlette/httpx TestClient deprecation. Frontend
  `npm.cmd test`: **32 passed, 0 failed, 0 skipped**. Vite 6.4.5 production
  build: success, 35 modules, output in `%TEMP%`.
- Focused benchmark/measurement suite: **19 passed**. One real defect was
  fixed: pre-request SSE replay entries could be counted as negative delivery
  latency; such entries are now ignored, and duplicates do not count as a
  new-event SSE broadcast.
- Evidence files are in the ACL-protected user-local
  `%LOCALAPPDATA%\DAHIN\Realtime` acceptance directory, not Git. The public
  operational app, databases, signing keys, and backups were not changed by
  the isolated regression run. The existing local operational app/sensors
  remain up for the user's session.

**Initial run:** 2026-12-03. **Final verification:** 2026-12-04. Live service
checks used temporary application data and test-only tokens. No repository
database, checkpoint key, or production signing key was used.

## Automated results

### Final acceptance rerun (2026-12-04)

- Backend: **416 passed, 0 failed, 0 skipped, 1 warning in 237.01s** from a
  fresh source-only copy. The `cowrie_events.jsonl`, `suricata_eve.jsonl`, and
  `zeek_conn.log` fixtures were verified byte-for-byte before pytest. The
  warning is the existing Starlette/httpx `TestClient` deprecation.
- The preceding full run had 413 passes and three failures because the node
  demonstration now retains two publisher records while the old test expected
  one. The test now compares observed local count against the harness's
  explicit expected count. No scenario or validation was skipped.
- Focused `test_multi_node_demo.py` and `test_network_sync_worker.py`:
  **6 passed in 115.62s**.
- Frontend: **31 passed, 0 failed, 0 skipped**. Production build succeeded
  with Vite 6.4.5 and 35 modules; output was written under `%TEMP%`.
- Current source had `git diff --check` rerun after the test correction and
  documentation changes; see final command result in the completion report.
- Browser visual verification did not pass or fail: it was blocked because
  the browser access host was unavailable and the native Chrome bridge could
  not activate its minimized window. The isolated API health and Vite shell
  returned HTTP 200, proving startup only.

| Check | Result |
|---|---|
| Baseline isolated backend suite before real-time changes | 404 passed, 1 warning (historical run on this branch before final changes). |
| Focused telemetry/follower/deployment/worker run | 65 passed, 1 warning before cooldown hardening. |
| Focused telemetry run after cooldown change | 16 passed, 1 warning. |
| Full backend suite before cooldown-only source/test adjustment | 414 passed, 0 failed, 0 skipped, 1 warning, 207.60 seconds; historical, superseded by final run below. |
| Frontend `npm.cmd test` | 30 passed, 0 failed, 0 skipped. |
| Frontend Vite build | Succeeded; Vite 6.4.5 transformed 35 modules; output was written to `%TEMP%`. |
| Three-node signed localhost demo (earlier direct path) | Passed; signature checks, pending imports, duplicate recognition, tamper rejection, offline/restart recovery, and database/key isolation were observed. |
| Isolated backend suite before heartbeat middleware fix (2026-12-04) | **415 passed, 0 failed, 0 skipped, 1 warning**, 210.73 seconds. Source-only temporary copy; required Cowrie/Suricata/Zeek fixtures were verified byte-for-byte before pytest. |
| Final frontend `npm.cmd test` (2026-12-04) | **31 passed, 0 failed, 0 skipped**, 3.09 seconds. |
| Final Vite production build (2026-12-04) | **Succeeded**, Vite 6.4.5, 35 modules; operational config `VITE_PUBLIC_DEMO=false`, `VITE_API_BASE_URL=http://127.0.0.1:8000/api/v1`; output under `%TEMP%`. |
| Focused middleware/heartbeat regression after fix | **1 passed, 1 warning**, 11.10 seconds. With reader/admin tokens configured, the dedicated telemetry token can reach the heartbeat route; sensor listing still requires the reader token. |
| Isolated live Cowrie-to-API check (2026-12-04) | **Passed**: copied the existing container log into a disposable source/data directory, replayed 30 records via the current CLI to loopback API; 30 accepted, 0 duplicates, CLI heartbeat accepted, registry `recent`, count 1. The temporary API and raw log copy were removed; existing Cowrie container unchanged. |
| Final isolated backend suite after heartbeat middleware fix and unauthorized-listing assertion (2026-12-04) | **415 passed, 0 failed, 0 skipped, 1 warning**, 211.37 seconds. This is the current-source result. |
| `git diff --check` | Passed after the final source and documentation updates on 2026-12-04. |

The only observed test warning is Starlette's deprecation notice for using
`httpx` with `starlette.testclient`.

## Genuine Cowrie workflow

Docker context `desktop-linux` was reachable through the authorized local
execution check; the existing `honeypot-cowrie` container was running. The
existing local SSH probe ran inside that container and reported three
controlled sessions complete. It used invented credentials, did not request
a shell, and did not issue commands on the host.

The existing Cowrie JSON log was copied only to a temporary isolated
directory. The authenticated adapter accepted 15 records for one probe,
covering 3 each of `cowrie_login_success`, `cowrie_other`,
`cowrie_session_closed`, `cowrie_session_connected`, and
`cowrie_session_metadata`. Replaying the same 15 source records with the same
sensor identity returned 15 duplicates and did not add ledger rows.

A second run exercised the documented PowerShell follower with the API and
cursor in temporary storage. A second controlled probe produced 15 accepted
Cowrie records. The isolated API exposed Cowrie event summaries, one profile,
one incident using `cowrie_repeated_sessions_from_source`, and a valid local
hash chain with 30 entries across both probes. The profile classifier was
`unknown` for the successful-only evidence; its synthetic model version and
anomaly score were present. No alert was generated for these successful
emulated logins. A missing ingestion bearer token returned HTTP 401.

The first direct follower attempt stopped after detecting a source-log prefix
change; its cursor did not move past the failed record. Starting with a new
cursor at EOF is safe only after the operator inspects the log rotation and
accepts that older contents will not be backfilled by that cursor. This is a
fail-closed behavior, not proof of automatic rotation recovery.

## Limitations

- The source timestamps and server ingestion timestamps are not jointly
  persisted, so end-to-end ingestion latency and event loss were not measured.
- The dashboard's existing SSE and data transformations are covered by tests,
  including heartbeat refresh events and build, but no browser visual session
  was performed in this run.
- No Zeek or Suricata executable/image was available for live capture; only
  their existing fixture adapters are tested.
- The event-driven profile feature is opt-in and requires a locally trained
  synthetic model. It does not establish real-world classifier accuracy.
- Alerts are process-local; incidents and events have separate persistence.
- Synthetic activation only changes the local API decoy catalog; no real
  decoy listener is deployed.
- The current polling worker is covered by a live-process integration test,
  and current 3-, 4-, and 5-node localhost runs passed. A single worker run
  measured approximately 4.1s, 3.7s, and 4.4s wall time by node count. This is
  not a sustained network benchmark or consensus protocol.
- Sensor heartbeat API/storage and frontend update behavior are covered by the
  full backend and frontend suites. An isolated HTTP check verified live
  heartbeat delivery from the adapter against existing genuine Cowrie log
  records. Rendered sensor status remains unverified.

See [`REALTIME_CHECKPOINT.md`](REALTIME_CHECKPOINT.md) and
[`REALTIME_FINAL_ACCEPTANCE.md`](REALTIME_FINAL_ACCEPTANCE.md) for the final
acceptance matrix and remaining gaps.
## Final recovery run (2026-12-05)

After the generated-decoy listener was changed to render bounded synthetic
bundle content (escaped before HTML output), the corrected backend suite was
rerun in an isolated source-only copy. Required fixtures were present at the
expected byte lengths: Cowrie JSONL 1,298; Suricata EVE JSONL 2,145; Zeek TSV
590. Result: **432 passed, 0 failed, 0 skipped, 1 warning in 271.32s**. The
warning remains Starlette's deprecated `httpx` integration in TestClient.
Focused loopback runtime/API and benchmark tests: **14 passed, 1 warning in
48.65s**. The sensor PowerShell script parsed successfully after the
existing-directory SID fix. `git diff --check` is recorded in the final
working-tree review, not inferred from pytest.

A live isolated Cowrie follower run used the existing loopback-only container
and the repository's bounded no-shell probe (three sessions). Its cursor
advanced on actual Cowrie JSON output; the isolated ledger was valid. A
same-origin restart/resume check confirmed idle cursor stability and later
advancement after a new controlled probe. A different-origin cursor retry was
rejected without moving the cursor. A separate API restart test restored
fixture-backed Cowrie summaries, one incident, one profile, and a valid
23-entry ledger.

The local one-batch benchmark ran the actual parser/API/ledger/SSE path using
bundled test fixtures, not a live sensor. Batch 2 accepted 8/8 records, 0 loss
as defined by the harness, 0.516 records/s, ingestion median/p95
30.950/46.533 ms, SSE median/p95 31.116/46.746 ms, mean CPU 1.77%, and peak
working set 189,112,320 bytes over 16.79 seconds. Batch 1 measured API
visibility median/p95 50.099/170.347 ms and SSE median/p95 31.304/151.074 ms.
Sample counts were eight per latency series; do not treat these as sustained
capacity or a browser render metric.

A real visual browser check remains incomplete. Chrome and Edge headless each
failed before DOM rendering with the environment error `GPU process isn't
usable`; no screenshot, console, or browser network result is claimed.

## Final regression after decoy lifecycle clarification (2026-12-22)

The first two whole-suite attempts exposed isolation-procedure mistakes, not
application failures: one placed pytest's database root inside the source
copy (correctly rejected by public-demo path protection), and the next put
pytest's temp root inside the application temp root (so the test of an
outside-temp path was no longer outside). A third run used separate source,
pytest, and runtime temp roots and passed.

The final source-only backend copy retained legitimate `.log` fixtures and
verified these exact lengths before execution: `cowrie_events.jsonl` 1,298
bytes, `suricata_eve.jsonl` 2,145 bytes, and `zeek_conn.log` 590 bytes. Both
existing ML artifacts were copied only into this temporary source copy; no
application databases, private keys, backups, or raw runtime logs were
copied. Command shape:

```powershell
python -m pytest backend\tests -q --rootdir $copyRoot --basetemp $pytestRoot -p no:cacheprovider
```

Observed result: **432 passed, 0 failed, 0 skipped, 1 warning in 248.15s**.
The warning is Starlette's `TestClient` deprecation for its current httpx
integration. An isolated focused listener test passed **1/1** in 8.36s.

Frontend command `npm.cmd test` returned **32 passed, 0 failed, 0 skipped**.
The production command used `VITE_PUBLIC_DEMO=false`,
`VITE_API_BASE_URL=http://127.0.0.1:8000/api/v1`, and
`npm.cmd run build -- --outDir <unique %TEMP% directory>`; Vite 6.4.5 built
35 modules successfully. The external output-directory warning was
informational.

## Final closure verification (2026-12-22)

The backend suite was rerun from a new source-only temporary copy using the
copy procedure in `docs/TESTING.md`. Before pytest, the required fixture files
`cowrie_events.jsonl`, `suricata_eve.jsonl`, and `zeek_conn.log` were confirmed
present with matching source/copy lengths. Pytest used a separate temporary
basetemp and app temp directory, with `-p no:cacheprovider`. Actual result:
**439 passed, 0 failed, 0 skipped, 1 warning in 222.94s**. The only warning is
Starlette's current httpx-backed TestClient deprecation.

The final frontend command `npm.cmd test` returned **32 passed, 0 failed,
0 skipped**. The production command used `VITE_PUBLIC_DEMO=false`,
`VITE_API_BASE_URL=http://127.0.0.1:8000/api/v1`, and
`npm.cmd run build -- --outDir <unique %TEMP% path>`; Vite 6.4.5 built 35
modules successfully.

An isolated PowerShell manager lifecycle check used a fresh `%TEMP%`-backed
`LOCALAPPDATA`: setup with a fresh runtime, start in core mode, authenticated
verify, API-only restart, authenticated verify, and stop. Listener ownership
was verified and manager-owned API/UI processes were stopped. The process
execution-policy bypass was scoped to each child PowerShell invocation; no
machine policy was changed.

The Playwright acceptance evidence is preserved outside the repository in the
timestamped acceptance run directory. It confirms authenticated desktop and
mobile React rendering, five dashboard panels, mobile navigation/overflow,
zero JS/console errors, and loopback-only API/UI request origins. The runner
reports sensor-origin browser timing as blocked because no genuine sensor
record was generated in that run; a separate API-origin SSE smoke measured
157 ms and must not be interpreted as sensor-to-browser latency.

No live Zeek or Suricata process was available, Docker Engine was inaccessible
through the current Windows execution identity, and a sustained genuine-sensor
benchmark or three-sensor restart-recovery run was not performed. Those
acceptance items remain blocked, not passed.

## Final closure verification (2026-12-24)

The latest complete backend suite was run from a fresh source-only temporary
copy. The deliberate fixtures `cowrie_events.jsonl`, `suricata_eve.jsonl`,
and `zeek_conn.log` were SHA-256 checked against the originals before test
execution. Separate temporary directories were used for the source copy,
pytest basetemp, and test application temp root. Exact command form:

```powershell
$env:PYTHONPATH = "$copyRoot\backend;$copyRoot"
$env:TEMP = $appTemp
$env:TMP = $appTemp
& (Join-Path $repoRoot '.venv\Scripts\python.exe') -m pytest backend/tests -q `
  --rootdir=$copyRoot --basetemp=$pytestTemp -p no:cacheprovider
```

Actual result: **444 passed, 0 failed, 0 skipped, 1 warning in 260.44s**.
The warning is Starlette's existing deprecation notice for its current
`httpx`-backed `TestClient` integration. `psutil>=6.1,<8.0` is now declared
in `backend/requirements.txt`; version 7.2.2 was installed only in the
project virtual environment for resource sampling.

`npm.cmd test` reported **32 passed, 0 failed, 0 skipped**. Production build
used `VITE_PUBLIC_DEMO=true`, `VITE_API_BASE_URL=/api/v1`, and an output
directory under `%TEMP%`; Vite 6.4.5 transformed 35 modules and succeeded.

Four authenticated Playwright desktop/mobile runs passed. Each rendered the
five operational panels, reported zero browser errors, and contacted only
`127.0.0.1:5173` and `127.0.0.1:8000`. Twelve genuine Cowrie
sensor-timestamp-to-DOM samples produced median 12,422.5 ms and nearest-rank
p95 31,669 ms. Screenshots and output remain under LocalAppData, outside the
repository.

Separate integration checks passed: a four-process signed peer transfer,
untrusted/tampered rejection and peer restart recovery; a real loopback
synthetic-decoy activation/health/interaction/rollback through the running
operator API; and fresh isolated manager setup/start/health/ledger/stop on
alternate loopback ports. The existing user-managed stack was left running.

## Log-rotation fix regression (2026-12-28)

After the shared cursor recovery and sensor ingestion-failure status changes,
focused Cowrie, Zeek, Suricata, and telemetry tests reported **83 passed, 0
failed, 1 Starlette/httpx deprecation warning**. The complete backend suite
then ran from a fresh source-only copy with the Cowrie, Suricata, and Zeek
fixtures verified before execution: **450 passed, 0 failed, 0 skipped, 1
warning in 279.74s**. The warning is Starlette's existing `TestClient`/httpx
deprecation. Frontend tests reported **32 passed, 0 failed, 0 skipped**. The
Vite 6.4.5 build succeeded with `VITE_PUBLIC_DEMO=false` and
`VITE_API_BASE_URL=http://127.0.0.1:8000/api/v1`; output went to `%TEMP%`.

The PowerShell collector parsed successfully. Cowrie rotation enumeration
also ran against the live hardened container, listing six rotated files using
Cowrie's bundled Python runtime because `find` and `stat` are absent. No test
copy included operational SQLite stores, keys, backups, or raw sensor logs.
