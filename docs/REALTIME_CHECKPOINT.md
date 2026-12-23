# DAHIN Real-Time Upgrade Checkpoint

## Final live operational acceptance (2026-12-23)

- Confirmed Docker context `desktop-linux`, Engine 29.9.3, with the existing
  Cowrie container and loopback Zeek/Suricata sidecars running. The ordinary
  sandbox identity could not open Docker's Windows named pipe; the check and
  controlled lab used narrowly approved local PowerShell execution. No Docker
  permissions/configuration or host exposure were changed.
- Live acceptance: `scripts/dahin-acceptance.ps1 -FullSensors -RunBrowser
  -RunBenchmark -RunRecovery -BenchmarkDurationSeconds 30
  -RecoveryWindowSeconds 10` completed with **17 PASS, 0 FAIL, 0 BLOCKED,
  3 NOT RUN**. Fresh genuine Cowrie, Zeek, and Suricata records and recent
  authenticated heartbeats were observed after controlled in-container SSH
  probes; Playwright rendered desktop and mobile views.
- Live sensor restart recovery restarted all three sensor containers, the
  backend, and the follower. All sources advanced persistent cursors and
  produced new event IDs; one exact replay per source was a duplicate and did
  not append to the ledger; ledger verification was valid. Observed recovery
  duration: **52.515 s**.
- Thirty-second controlled Cowrie benchmark: 30 records seen, 1 accepted by
  the benchmark request, 29 confirmed duplicates already delivered by the
  concurrent follower, 0 unaccounted, measured loss 0, 0.961 records/s.
  Ingestion median/p95 30.253/130.705 ms; authenticated API visibility
  118.403/230.692 ms; SSE 96.316 ms (one accepted-event sample). Browser
  sensor-to-DOM latency: 3 samples, median 9,217 ms, nearest-rank p95
  13,887 ms. CPU/RSS were unavailable because `psutil` is absent; the burst is
  not capacity evidence.
- Final tests: fresh source-only backend suite **444 passed, 0 failed,
  0 skipped, 1 Starlette/httpx deprecation warning in 197.49 s**; frontend
  **32 passed**; Vite 6.4.5 production build succeeded (35 modules) into a
  temporary directory. Focused benchmark suite: **19 passed**.
- A real measurement defect was fixed: the benchmark now ignores an SSE replay
  timestamped before the measured request and only counts SSE for newly
  accepted events. A regression test covers stale stream replay.
- The harness leaves peer-process recovery, an active live decoy listener,
  and shutdown of pre-existing managed services as NOT RUN. The full suite
  exercises 3/4/5-node signed exchange and loopback listener start/health/
  rollback using isolated test stores; no operational node config was
  present. Existing services remain running by design. No commit, push,
  deployment, or release operation occurred.

## Final seven-requirement closure checkpoint (2026-12-22)

- Added a Windows PowerShell manager at `scripts/dahin.ps1` with setup,
  start/stop/restart, API-only restart, status, authenticated verify, logs,
  local replication demo, and sustained benchmark commands. It creates a
  fresh non-overwriting backend runtime copy and user-restricted LocalAppData
  state, checks loopback ports, validates launched listener path/start time,
  and only stops matching tracked processes. `core` and `full` are explicitly
  distinguished; configured peer sync is opt-in.
- Added `scripts/dahin-acceptance.ps1`, `scripts/sensor-recovery.ps1`, and
  `scripts/browser-smoke.mjs`. The runner emits a new JSON/Markdown report per
  timestamped run and uses PASS/FAIL/BLOCKED/NOT RUN without passing absent
  sensors. Sensor recovery requires new log bytes and zero immediate replay.
- Added `app.telemetry.sustained_benchmark` and regression tests. It uses the
  existing adapter and cursor; no traffic is generated and log provenance is
  not cryptographically attested.
- Added a focused CORS regression fix: CORS wraps authorization so expected
  browser auth 401 responses carry the exact allowed origin. Focused isolated
  tests: **8 passed, 1 existing Starlette/httpx warning**. Sustained and
  existing batch benchmark tests: **14 passed**.
- Playwright was installed as a project-local dev dependency and Chromium in
  the user-local browser cache. A fresh isolated API/Vite run completed actual
  desktop/mobile React rendering and authentication. Five requested panel
  headings rendered, mobile navigation and horizontal-overflow checks passed,
  no JS/console errors occurred, request origins stayed on loopback, and a
  normalized API event appeared in the SSE DOM in **157 ms**. Screenshots
  were saved to the isolated LocalAppData acceptance directory, outside Git.
- Latest actual runtime commands: manager setup/start/status/stop and the
  Playwright smoke passed. API/UI listeners were stopped by the manager after
  the test. Existing unrelated processes/services were not touched.
- Docker remains blocked in this execution context: `docker context show`
  returned `default`, and `docker info` could not open
  `npipe:////./pipe/docker_engine`. Native Zeek/Suricata executables are
  absent. No new live sensor evidence was generated.
- **Final verification completed (2026-12-22):** the fresh source-only backend
  suite passed **439 tests, 0 failures, 0 skips, 1 existing warning** in
  222.94s; required Cowrie, Suricata, and Zeek fixtures were present and
  byte-equal before pytest. Frontend tests passed **32/32**. The operational
  Vite production build succeeded (35 modules, output in `%TEMP%`). A fresh
  isolated manager run completed setup/start, authenticated verify,
  backend-restart, verify, and stop; the manager stopped its own listeners.
  A Playwright acceptance run rendered desktop/mobile UI, passed the DOM,
  responsive, console, and loopback-origin assertions. Its report correctly
  marked genuine sensor-to-browser timing blocked because no live sensor event
  was supplied. `git diff --check` passed without whitespace errors; Git
  emitted only configured LF-to-CRLF notices.
- **Still blocked:** live Zeek/Suricata capture, all-three-sensor restart
  recovery, and sustained genuine-sensor performance. Docker's Engine pipe is
  unavailable to this execution identity and native Zeek/Suricata executables
  are absent. Do not present fixture or API-origin evidence as live sensor
  evidence.

Final local verification checkpoint: 2026-12-04. This records measured
evidence and unresolved acceptance conditions; it does not assert production
readiness.

Earlier checkpoint rows are historical. The appended 2026-12-22 recovery
update and final 30-item acceptance matrix supersede earlier status and test
counts.

## Repository and preservation state

- Branch: `dahin-realtime-ops`; base HEAD observed as
  `1c6d5eaf72556c373df7cf0c204a1494f5054169`.
- `main` and peeled `v1.0.0` were previously verified at
  `ea5b214a5a13061984bfd5533c48f0207ffc6b6c`.
- No commit, push, merge, tag, deployment, database reset, or signing-key
  change was performed.
- Pre-existing backup files, `test-event.json`, and the zero-byte placement
  audit file were preserved and excluded from temporary test copies.
- The current execution identity cannot access Docker's Windows named pipe;
  `docker ps` was denied. A prior authorized read-only check found a loopback
  Cowrie container attached only to an internal network with no host SSH
  binding. Current container state is therefore not freshly verified here.
- Temporary API and Vite services used ports 18602 and 18601 on loopback and
  returned HTTP 200 from `/health` and `/`, respectively. They used an
  isolated source/app directory in `%TEMP%`; no production database or key
  was selected. Their visual dashboard could not be inspected because the
  browser access host was unavailable and native Chrome was minimized.

## Current implementation and operational evidence

- Telemetry ingestion is authenticated, bounded, deduplicated, appended to the
  local event ledger, and exposed to the in-process SSE event stream. Cowrie
  uses a cursor-based CLI/follower with explicit handling for retry, duplicate,
  malformed events, and log identity changes.
- During the current live probe, the in-container probe generated three
  controlled sessions. An updated Cowrie log snapshot was read by the current
  adapter and **15 fresh records were accepted** by the isolated API (3 each
  of five Cowrie event types). The CLI also exercised the sensor heartbeat.
  The profile/incident API previously showed the profile automation and an
  incident for Cowrie events. This establishes real Cowrie-origin records,
  but not a fully automated continuous Docker-to-API process in this execution
  environment: Docker log copying was denied to the sandbox identity.
- Profile recomputation is opt-in, thresholded, and rate-limited. It uses a
  locally generated synthetic-trained model; it does not retrain on incoming
  telemetry. Successful-only Cowrie evidence may remain `unknown`.
- Sensor heartbeats are stored separately and surfaced through API/SSE
  refresh. A heartbeat is self-reported by a holder of the shared telemetry
  token, not authenticated hardware identity or proof of complete delivery.
- Alerts are rule-based and process-local. Incidents and event ledger data
  persist separately. A matching alert is a triage signal, not proof of attack.
- Recommendation approval changes only the local synthetic decoy catalog;
  rollback is supported. It does not start or deploy a listener/container or
  change a network policy.
- The node sync worker polls configured enabled peers, skips successful
  deliveries, and retries failures. Three-, four-, and five-node localhost
  experiments used independent temporary stores and generated keys; polling
  delivered signed records to trusted peers as pending. The harness exercised
  duplicate, tamper, untrusted publisher, peer outage/recovery, key uniqueness,
  and database isolation cases. This is not multi-machine replication or
  consensus.

## Final automated verification

- Full backend suite from a fresh source-only copy, with fixtures verified
  byte-for-byte: **416 passed, 0 failed, 0 skipped, 1 warning in 237.01s**.
  The warning is the existing Starlette/httpx `TestClient` deprecation.
- The first full run after adding the polling-worker scenario exposed three
  stale expected-count assertions (413 passed, 3 failed). The harness correctly
  retained two local records; the test now compares observed count with the
  harness's explicit expected count. Corrected run: **416 passed**.
- Focused node fanout and sync-worker tests: **6 passed in 115.62s**.
- Frontend `npm.cmd test`: **31 passed, 0 failed, 0 skipped**.
- Vite production build: **passed**, Vite 6.4.5, 35 modules, using
  `VITE_PUBLIC_DEMO=false` and
  `VITE_API_BASE_URL=http://127.0.0.1:8000/api/v1`; output went to `%TEMP%`.
- The three-, four-, and five-node polling demo measured approximately 4.1s,
  3.7s, and 4.4s wall time, one run each. These are local harness timings,
  not service latency percentiles or capacity benchmarks.

## Acceptance status

| Requirement | Status | Evidence / limit |
|---|---|---|
| Cowrie-origin event ingestion | Partial pass | Fresh 15-record controlled probe accepted by isolated API from updated log snapshot; automated Docker log following was blocked by execution identity permissions. |
| Continuous Zeek and Suricata input | Not verified | Parser fixtures/tests exist; no genuine live sensor event or capture was produced. |
| Live operational dashboard rendering | Blocked | Services returned 200, but browser host unavailable and Chrome bridge could not activate the minimized window. No visual-rendering claim. |
| Event-driven behavioral analysis | Partial pass | Opt-in profile automation exists and 15 Cowrie events were accepted; model is synthetic-trained, not validated for real-world classification. |
| Incident correlation | Partial pass | Persisted rule-based incident observed from Cowrie-origin events; no claim that every alert/incident is true positive. |
| Isolated decoy deployment | Not implemented | Approval creates local synthetic catalog entries only. No listener or host/network service exists. |
| Signed multi-node synchronization | Local prototype pass | Polling worker and 3–5 node localhost experiments passed with generated keys and separate temporary stores; not geographically independent nodes or consensus. |
| Restart recovery | Partial pass | Peer outage/recovery is exercised by node tests. Live sensor/backend restart recovery was not measured end-to-end in this run. |
| Operational performance | Not measured | No sustained throughput, event-loss, event-to-dashboard latency, CPU, memory, or recovery-time benchmark. Single-run node demo timings are not a performance study. |
| Security / regression | Automated suite pass | Full backend/frontend suites and production build passed; this is not penetration testing or production deployment review. |

The full operational acceptance directive is **not complete**. Keep the
operational service loopback-only. See
[`REALTIME_FINAL_ACCEPTANCE.md`](REALTIME_FINAL_ACCEPTANCE.md),
[`REALTIME_TEST_REPORT.md`](REALTIME_TEST_REPORT.md),
[`REALTIME_SECURITY_AUDIT.md`](REALTIME_SECURITY_AUDIT.md), and
[`REALTIME_DEPLOYMENT_GUIDE.md`](REALTIME_DEPLOYMENT_GUIDE.md). No commit or
push is authorized by this checkpoint.
## Interrupted-session recovery update (2026-12-05)

This entry supersedes the 2026-12-04 current-state rows above while keeping
those earlier observations as historical evidence.

- Branch remained `dahin-realtime-ops`; no commit, merge, push, tag, or deploy
  occurred. The working tree still contains pre-existing backup files and
  other untracked research/user artifacts; they were preserved.
- The final code revision passed the full backend suite from a source-only
  temporary copy: **432 passed, 0 failed, 0 skipped, 1 Starlette/httpx
  deprecation warning in 271.32s**. The three parser fixtures were verified
  before pytest. Focused decoy-runtime/endpoint/benchmark tests: **14 passed,
  1 same warning in 48.65s**. The first full run after the decoy-content
  change found one too-strict safety-marker condition; bundle-generated
  `DISABLED_SYNTHETIC` identities were then accepted explicitly and regression
  tests passed. No assertion was removed.
- A read-only elevated local check reported Docker context `desktop-linux`,
  Engine 29.9.3, and existing `honeypot-cowrie` Up 2 days, with only
  `2222/tcp` in the container and no published host mapping. The existing
  container was retained. `docker image ls` contained only `cowrie/cowrie`
  and host lookups found no Zeek or Suricata binaries.
- Genuine Cowrie check: three controlled SSH sessions were generated by the
  existing in-container no-shell probe. The continuous loopback PowerShell
  follower processed the actual Cowrie JSON log in a temporary source/data
  copy; the cursor advanced, 8 Cowrie event summaries were initially visible,
  one profile was produced, and an 8-entry ledger verified valid. After the
  API process was restarted on the same configured origin, the cursor stayed
  stable while idle, then advanced on later Cowrie output; the final isolated
  ledger verified valid with 45 entries. One deliberate API-origin mismatch
  was rejected by the cursor identity check without resetting it.
- Separate fixture integration check: 16 Cowrie summaries, 7 Suricata fixture
  events (one alert), one correlated incident, one profile, and a valid
  23-entry ledger were observed. After restarting that isolated API, the same
  counts and valid ledger were restored. These Suricata records were fixtures,
  not live sensor output.
- One-batch synthetic Cowrie-fixture benchmark (8 records): 8 accepted, 0
  duplicates, 0 unaccounted; 0.516 records/s; ingestion median/p95
  30.950/46.533 ms; SSE delivery median/p95 31.116/46.746 ms; sampled mean
  backend CPU 1.77%; sampled peak working set 189,112,320 bytes; 16.79s
  monitoring window. The first independent batch measured API visibility
  median/p95 50.099/170.347 ms and SSE median/p95 31.304/151.074 ms. These are
  tiny local fixture batches, not sustained throughput or production SLOs.
- The optional listener now serves the approved bundle-generated synthetic
  asset fields as bounded, escaped HTML, in addition to loopback health,
  interaction recording, rollback, and shutdown. It remains an inert HTTP
  demonstration endpoint, not an SSH/container honeypot or network policy.
  The PowerShell follower now resolves the current user SID for both existing
  and newly created data directories without changing an existing ACL.
- Browser verification remains blocked. Isolated API and Vite were started;
  Chrome and Edge headless attempts exited before rendering with
  `GPU process isn't usable`. Vite port 5173 was already occupied by an
  unidentified process and was not touched; our Vite attempt used 51831.
- Temporary API/Vite sessions were stopped. The existing Cowrie container
  remains running. Zeek/Suricata live sensing and dashboard visual rendering
  remain unverified. Full operational readiness remains **NO-GO**.

## Recovery and final validation update (2026-12-22)

- The checkout remains on `dahin-realtime-ops`. Existing modified and
  untracked work, including backup files and `test-event.json`, was preserved.
  No commit, push, merge, tag, deployment, or repository database operation
  occurred.
- A bounded API clarification was added for decoy lifecycle reporting. A
  successful service activation now makes an HTTP request to the listener's
  loopback `/healthz` before returning `health=healthy`; deployment listing
  separates persistent catalog state from the actual process-local listener
  state. The listener status checks whether its server thread is still alive.
  The React operations view displays this actual loopback service state.
- Focused loopback API test: **1 passed, 1 existing warning in 8.36s**.
  It verifies admin-only activation, a real listener HTTP health response,
  actual state separate from catalog state, one recorded interaction, and
  shutdown/rollback.
- Final backend run used a source-only copy, excluded database/key/backup and
  log artifacts, retained all three parser fixtures, and copied the two
  existing model artifacts only into the temporary test copy. Test temp data
  and pytest basetemp were isolated from both the checkout and each other.
  Result: **432 passed, 0 failed, 0 skipped, 1 existing Starlette/httpx
  deprecation warning in 248.15s**.
- Final frontend run: **32 passed, 0 failed, 0 skipped**. The production Vite
  build succeeded with `VITE_PUBLIC_DEMO=false` and
  `VITE_API_BASE_URL=http://127.0.0.1:8000/api/v1`, output under `%TEMP%`.
- Current Docker check was repeated with elevated read-only execution. Context
  was `desktop-linux`, but the configured
  `npipe:////./pipe/dockerDesktopLinuxEngine` did not exist. No container or
  image inventory could be read. Host Zeek and Suricata commands were absent.
  Nothing was installed, downloaded, or reconfigured.
- Browser inventory returned `Browsers: The browser access host is
  unavailable`; Playwright, Puppeteer, and Selenium are not installed in the
  existing project environment. No browser session, screenshot, DOM, console,
  network trace, or rendered-dashboard result is claimed.
- Full operational acceptance remains **NO-GO**. Current requirement-by-
  requirement status and historical-vs-current evidence are in
  [`REALTIME_FINAL_ACCEPTANCE.md`](REALTIME_FINAL_ACCEPTANCE.md).

## Final closure checkpoint (2026-12-24)

- Branch confirmed as `dahin-realtime-ops`, HEAD `1c6d5ea` at inspection;
  no staging, commit, push, merge, tag, or deploy occurred. All prior
  modified/untracked files remain present.
- The three previously omitted integrated checks completed: isolated four
  process peer recovery passed; live operator loopback synthetic decoy
  evaluation/approval/activation/health/read/rollback passed; fresh manager
  setup/start/health/ledger/stop passed on alternate loopback ports. Existing
  stack and sensor containers were not stopped.
- Five-minute live Cowrie benchmark: 255 records, 65 accepted, 190 confirmed
  duplicates, 0 unaccounted, 0.847 records/s; ingestion/API/SSE p95
  264.544/298.404/276.015 ms; backend process CPU mean 81.986% over 18
  non-empty windows; peak RSS 213,045,248 bytes.
- Twelve Playwright sensor-timestamp-to-DOM samples: median 12,422.5 ms,
  nearest-rank p95 31,669 ms. API/SSE p95 was below 300 ms; no code change
  was made because the measurement does not isolate a dashboard delay.
- `backend/requirements.txt` adds `psutil>=6.1,<8.0`; psutil 7.2.2 was
  installed in `.venv` for the benchmark. Fresh isolated backend suite:
  **444 passed, 0 failed, 0 skipped, 1 warning, 260.44s**. Frontend:
  **32 passed**. Production Vite build passed to `%TEMP%`.
- Four browser runs verified five dashboard panels, desktop/mobile layout,
  zero JS/console errors, and loopback-only request origins. Screenshots and
  benchmark JSON are under `%LOCALAPPDATA%\DAHIN\Realtime`, outside Git.
- The scoped matrix is 30/30 PASS based on accumulated genuine local sensor,
  process-integration, isolated-test, and browser evidence. This does not
  establish WAN availability, consensus, public production security, or
  real-world ML effectiveness. No release operation was authorized/performed.
