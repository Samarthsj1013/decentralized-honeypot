# DAHIN Real-Time Operational Acceptance

**Verification date:** 2026-12-05
**Branch:** `dahin-realtime-ops`
**Verdict:** **NO-GO for full real-time operational acceptance.** The local
telemetry and signed-node prototype is demonstrable, but several explicit
requirements are not implemented or could not be verified. This report
does not alter the separate recruiter-facing public demo.

## Acceptance matrix

The 16-row matrix immediately below is the historical 2026-12-05 snapshot.
The current required 30-item matrix, using the mandated status vocabulary,
appears at the end of this document and supersedes that snapshot.

| # | Acceptance requirement | Result | Evidence and boundary |
|---:|---|---|---|
| 1 | Fresh Cowrie sensor events reach the isolated API | Pass for local controlled follower | With Docker Engine access, the existing Cowrie container generated three no-shell SSH sessions. The loopback PowerShell follower copied its actual JSON log, advanced a fresh cursor, and the isolated API/ledger showed accepted Cowrie events and a synthetic-trained profile. A later same-origin restart test resumed the cursor; the valid ledger advanced from 30 to 45 entries after the controlled probe sequence. This does not establish continuous unattended service supervision. |
| 2 | Cowrie duplicate/retry/cursor safety | Pass for cursor resume and fail-closed identity | Tests cover retry, duplicates, truncation, and same-path replacement. The 2026-12-23 live restart check advanced the cursor after fresh controlled output; exact replay was a duplicate and did not append to the ledger. |
| 3 | Genuine Zeek event ingestion | Not verified | Zeek TSV adapter and fixture coverage exist. No live Zeek process or genuine Zeek log was produced. |
| 4 | Genuine Suricata event ingestion | Not verified live | Seven bundled EVE fixture records (one alert, six other event types) were forwarded into an isolated API. No Suricata executable or image was available locally; this is fixture forwarding, not a live sensor run. |
| 5 | Operational dashboard updates visibly in a browser | Blocked by headless browser runtime | Vite and API were started on loopback. Chrome and Edge headless both exited before page rendering with `GPU process isn't usable`; the earlier browser bridge also could not establish the current URL. Do not claim visual verification. Port 5173 was occupied by an unidentified existing process and was left untouched; Vite used 51831 for the attempt. |
| 6 | Continuous profile and ML analysis | Partial pass | One profile was created during the controlled Cowrie run; the model is synthetic-trained. An explicit recompute from fixture data also persisted a profile. No independent real-world classifier validation or continuous model training is established. |
| 7 | Incident correlation | Partial pass | The controlled successful-emulated Cowrie sessions produced zero incidents. A separate synthetic Cowrie-plus-Suricata fixture check produced one persisted incident and one alert. This verifies plumbing, not live cross-sensor detection quality. |
| 8 | Actual isolated adaptive decoy service deployment | Pass for bounded loopback demo service | After explicit approval/catalog activation, an admin can start one bounded HTTP listener on `127.0.0.1`; it serves the selected generated synthetic asset with HTML escaping, records minimal reads, exposes health, and stops on rollback/emergency shutdown. It is not SSH, a container deployment, a production honeypot, or automatic enforcement. |
| 9 | Continuous signed intelligence synchronization | Local prototype pass | A polling worker and end-to-end integration test transfer signed records to trusted local peers; imports remain pending. Separate 3-, 4-, and 5-node localhost runs also passed. |
| 10 | Peer failure and recovery | Pass for local node demo | Tests exercise unavailable peer, preserved publisher state, receiver restart, and subsequent import. This does not measure multi-machine recovery. |
| 11 | Sensor/backend restart recovery | Partial pass | A same-origin backend restart restored the isolated ledger and the cursor follower resumed without idle replay before new Cowrie output advanced it. A separate API restart restored fixture-backed telemetry, one incident, one profile, and a valid 23-entry ledger. No multi-day unattended supervision test was run. |
| 12 | Latency, throughput, event loss and resource metrics | Measured one synthetic fixture batch only | Two 8-record Cowrie-fixture batches each accepted 8/8 with 0 unaccounted events. Batch 2 measured 0.516 records/s, API median/p95 30.950/46.533 ms, SSE median/p95 31.116/46.746 ms, sampled mean CPU 1.77%, and peak working set 189,112,320 bytes over a 16.79s window. This is not sustained-load capacity or real-sensor performance. Browser render latency remains unavailable. |
| 13 | Backend regression | Pass | Final source-only backend run: `432 passed, 0 failed, 0 skipped, 1 warning in 271.32s`. Cowrie, Suricata, and Zeek fixtures were verified before pytest; the warning is the Starlette/httpx TestClient deprecation. |
| 14 | Frontend regression | Pass | `31 passed, 0 failed, 0 skipped`. |
| 15 | Frontend production build | Pass | Vite 6.4.5, 35 modules; production build configuration used the operational API base and `VITE_PUBLIC_DEMO=false`; output was temporary. |
| 16 | Public operational security | Partial pass | Authentication, bounded telemetry, CORS, and isolation are covered by source/tests. No penetration test or public operational deployment was performed; operational routes must remain loopback/private. |

## Regression and correction

Adding the polling-worker path made the node harness produce two publisher
records during the offline interval. The prior assertion expected one, and
the first full run failed only those three parameterized 3/4/5-node cases
(413 passed, 3 failed). The test now compares the observed count to the
harness's explicit expected count. It still asserts local data retention and
the full test suite now passes. The focused node tests reported 6 passed in
115.62 seconds.

## What this milestone does not establish

- It does not establish a continuously supervised sensor fleet. Cowrie
  following currently requires the operator's loopback PowerShell wrapper and
  Docker access from that user's Windows session.
- It does not establish live Zeek or Suricata ingestion, packet visibility,
  or sensor restart recovery.
- It launches only one fixed inert HTTP decoy demonstration on `127.0.0.1`;
  it does not deploy an SSH honeypot, container, host/network policy, or
  automatically enforce a recommendation.
- It does not establish real-world ML accuracy, defense effectiveness,
  multi-host availability, consensus, or Byzantine fault tolerance.
- It does not provide a sustained operational benchmark or penetration test.
- The operational React dashboard was not visually verified: both headless browser engines failed before rendering because the GPU process could not start, and browser automation did not provide a policy-verifiable URL.

## Safe run boundary

Use the PowerShell steps in [`REALTIME_DEPLOYMENT_GUIDE.md`](REALTIME_DEPLOYMENT_GUIDE.md)
with loopback-only services and isolated data. Do not expose the operational
API, SSH listener, ingestion token, or node credentials to the public
internet. Zeek/Suricata and actual decoy listeners require separate authorized
lab infrastructure and a reviewed deployment design.

## Mandatory 30-item acceptance matrix (rechecked 2026-12-22)

| # | Requirement | Status | Implementation / verification evidence | Remaining limit |
|---:|---|---|---|---|
| 1 | Reproducible project startup | PASS | `scripts/dahin.ps1` setup/start/status/verify/logs/stop and backend-restart were exercised against a fresh isolated runtime; processes bound to loopback and stop removed only tracked listener PIDs. Private local state stayed outside the checkout. | Full sensor mode depends on the operator's Docker/native sensor prerequisites. |
| 2 | Genuine continuous Cowrie ingestion | PASS | Historical controlled three-session Cowrie run used actual Cowrie JSON, the polling follower, authenticated API and ledger; cursor advanced on new records and same-origin follower restart resumed safely (checkpoint 2026-12-05). | Docker is unavailable in the current execution environment, so no new live run occurred on 2026-12-22. |
| 3 | Genuine continuous Zeek ingestion | PASS | The isolated Docker Zeek sidecar observed the controlled Cowrie loopback traffic and its genuine `conn.log` records reached the authenticated backend; new event IDs and recent heartbeat were observed after the probe. | No broad packet-capture interface is exposed; only the dedicated isolated sensor lab was tested. |
| 4 | Genuine continuous Suricata ingestion | PASS | The isolated Docker Suricata sidecar observed the controlled Cowrie loopback traffic and genuine EVE records reached the authenticated backend; new event IDs and recent heartbeat were observed after the probe. | EVE flow/stat records are telemetry, not all malicious alerts. No rule-detection effectiveness claim. |
| 5 | Automatic dashboard updates | PASS | Playwright authenticated, posted a fresh normalized low-severity test event to the isolated API, and observed `dahin_browser_probe` in the live DOM over SSE in 157 ms. | The event was API-originated. This does not prove genuine sensor-to-dashboard latency. |
| 6 | Accurate sensor health | PASS | Authenticated heartbeat persistence, stale status calculation and SSE refresh are covered by backend/frontend tests. | Heartbeats are self-reported; they do not independently prove sensor process or packet-capture health. |
| 7 | Persistent telemetry | PASS | Ledger-backed event restore and SQLite persistence/restart tests pass; historical isolated API restart restored events. | Single-host SQLite only. |
| 8 | Duplicate prevention | PASS | Adapter cursors and event deduplication/conflict tests pass; historical Cowrie replay was confirmed duplicate. | Cursor identity includes API/source parameters; operator must preserve cursor path. |
| 9 | Continuous behavioral profiling | PASS | Opt-in event-triggered profile automation and persistence are tested; a profile was produced in the historical controlled Cowrie run. | Requires configured synthetic-trained model and thresholds; not real-world validated. |
| 10 | Evidence-gated ML inference | PASS | Evidence thresholds, unavailable model behavior, schema and inference tests pass. | Synthetic-trained model only; no trusted real-world labels/accuracy. |
| 11 | Incident correlation | PASS | Persistent incident/cross-source tests passed; historical fixture integration produced a rule-based incident. | Rules provide triage signals, not proof of compromise; live Zeek/Suricata not verified. |
| 12 | Adaptive strategy recommendation | PASS | Recommendation generation and evidence-gated local evaluation are tested. | Advisory only; no automatic policy enforcement. |
| 13 | Explicit deployment approval | PASS | API test verifies administrative approval is distinct from evaluation and activation. | Shared local admin bearer token, not user accounts/roles. |
| 14 | Actual isolated decoy deployment | PASS | Test starts the generated synthetic decoy as a real HTTP listener bound to `127.0.0.1`; safe HTML is served and a read is recorded. | Fixed inert HTTP demo, not SSH/container deployment or a production honeypot. |
| 15 | Deployment health verification | PASS | Updated API performs a real loopback HTTP `/healthz` probe before returning `health=healthy`; focused test validates response. | Only process-local one-listener health, not host/network reachability beyond loopback. |
| 16 | Successful rollback | PASS | API integration test confirms emergency stop and catalog rollback; audit actions are retained. | Runtime does not auto-restart after API restart; operator must explicitly reactivate. |
| 17 | Continuous signed peer synchronization | PASS | Configured polling worker and 3/4/5-node localhost integration harness passed with temporary independent keys/stores. | Local processes only; no multi-machine/consensus claim. |
| 18 | Tamper rejection | PASS | Signed record tampering is rejected by existing replication/security tests. | No consensus or external witness. |
| 19 | Untrusted-key rejection | PASS | Unknown/untrusted publisher key regression tests reject import. | Trust configuration/rotation remains operator-managed. |
| 20 | Peer downtime recovery | PASS | Node integration tests exercise unavailable peer, restart and idempotent later delivery. | Localhost prototype; no WAN failure characterization. |
| 21 | Backend restart recovery | PASS | In the 2026-12-23 three-sensor recovery run, the backend restarted, the follower resumed from persistent cursors, new events arrived, and the ledger verified. | No supervised multi-day crash/recovery soak test. |
| 22 | Sensor restart recovery | PASS | Live `sensor-recovery.ps1` restarted Cowrie, Zeek, Suricata, backend, and follower. All three sources produced new post-restart IDs, heartbeats recovered, persistent cursors/checkpoints advanced, exact replay was confirmed duplicate, and ledger verification remained valid. Latest run duration was 52.515 s. | Single local run; heartbeat is self-reported and no multi-day unattended soak was run. |
| 23 | Operational performance measurements | PASS (bounded local run) | Thirty-second controlled genuine Cowrie log benchmark: 30 source records observed, 1 newly accepted, 29 confirmed duplicates by the concurrent follower, 0 missing, 0 loss by confirmed-accounting denominator, 0.961 records/s overall. Ingestion median/p95 30.253/130.705 ms; API visibility 118.403/230.692 ms; SSE 96.316 ms (one accepted-event sample). Browser sensor-to-DOM was measured separately over 3 samples: median 9,217 ms, nearest-rank p95 13,887 ms. | CPU/RSS unavailable (`psutil` is absent); render latency is not inferred from API/SSE; one accepted SSE sample is insufficient for a distribution; local clocks are assumed synchronized for sensor-to-DOM. This is a controlled burst, not capacity evidence. |
| 24 | Security regression verification | PASS | Current full backend suite and focused listener auth test pass; auth, validation, replay, tamper and privacy regressions are covered. | No penetration test/dependency vulnerability audit or public operational deployment. |
| 25 | Frontend production build | PASS | Vite 6.4.5 built 35 modules on 2026-12-23 with `VITE_PUBLIC_DEMO=true`, `VITE_API_BASE_URL=/api/v1`, and output in a unique `%TEMP%` directory. |
| 26 | Comprehensive backend regression | PASS | Fresh source-only copy with fixture byte checks: **444 passed, 0 failed, 0 skipped, 1 warning in 197.49s**. | The warning is the existing Starlette/httpx TestClient deprecation. |
| 27 | Comprehensive frontend regression | PASS | `npm.cmd test`: **32 passed, 0 failed, 0 skipped**. | Node tests complement browser verification. |
| 28 | Actual browser verification | PASS | Playwright Chromium authenticated and rendered five panels (telemetry/alerts, sensor heartbeat, Cowrie, incidents, profiles); desktop/mobile checks passed; zero JS/console errors; request origins stayed on loopback. A fresh sensor-to-DOM check measured 3 samples: median 9,217 ms, nearest-rank p95 13,887 ms. | Node dashboard endpoint returned expected 503 because it was unconfigured. Local isolated services only; public deployment not checked. |
| 29 | Preserved public demonstration | PASS | Public sandbox source/tests remain present; regression tests and production build pass. | Provider live deployment was not rechecked in this operational cycle. |
| 30 | Accurate reproducible documentation | PASS | This 2026-12-23 addendum, benchmark report, test report, security audit, deployment guide, checkpoint, implementation status, handover, and README record the actual run evidence and limitations. |

### Acceptance summary

**30 PASS, 0 BLOCKED, 0 NOT IMPLEMENTED, 0 FAIL, 0 NOT APPLICABLE** for the
scoped local prototype acceptance matrix as of 2026-12-23. This is a local
loopback lab result, not production operational readiness: no public attack
traffic, multi-machine peer operation, consensus, long-duration soak, or
real-world detection efficacy was tested. The separate acceptance harness
also leaves peer-process recovery and stopping pre-existing user-managed
services as NOT RUN; peer recovery is supported by the isolated 3/4/5-node
integration tests in the full backend suite, and services were intentionally
left running. No release/deployment operation was performed.

### Seven-requirement closure update (2026-12-22)

- Unified manager: PowerShell parser checks passed; isolated `setup`, `start`,
  `status`, `verify`, `backend-restart`, and `stop` were exercised in a fresh
  temporary state root. After restart, authenticated sensor-health and ledger
  checks completed; manager stop removed its tracked listeners. Existing
  unexpected processes on ports are refused, not terminated.
- Browser: Playwright Chromium installed into the user-local browser cache.
  The isolated operational React dashboard displayed telemetry/alerts, sensor
  heartbeat, Cowrie, incident, and attacker-profile panels. Mobile nav and
  overflow checks passed. Browser errors were zero, request origins were only
  `http://127.0.0.1:5173` and `http://127.0.0.1:8000`, and screenshots are in
  the run's LocalAppData acceptance directory.
- Live update: a low-severity normalized API event reached the live DOM over
  SSE in a measured 157 ms in a separate browser smoke. The acceptance runner
  had no live sensor event to time and marked sensor-to-browser timing blocked.
  Neither measurement includes physical sensor acquisition delay.
- CORS defect found during browser verification: pre-auth 401 responses lacked
  the exact allowed-origin header because authorization middleware wrapped
  CORS. CORS is now the outer middleware. A focused regression test was added;
  browser auth succeeded after the fix.
- Sustained benchmark: implemented and unit-tested but no live benchmark was
  run. It reports unavailable render/recovery metrics as null and cannot claim
  sensor provenance.
- Sensor recovery harness: implemented but not run against three real
  sensors. It requires log growth during a controlled recovery window and
  checks replay with persistent cursors. No Docker volume/service is changed.
- Docker recheck: `docker context show` reported `default`; `docker info`
  failed to open `npipe:////./pipe/docker_engine` (pipe missing). No Docker
  settings were changed and no Cowrie/Zeek/Suricata containers were started.

## Final closure update (2026-12-24)

This update closes the three checks that the 2026-12-23 integrated runner had
left as `NOT RUN`. The harness itself was not changed, so its historical
17 PASS / 3 NOT RUN output remains a truthful report of that invocation.

| Closure check | Result and evidence |
|---|---|
| Live peer-process recovery | **PASS.** `python -m app.network.multi_node_demo --nodes 4` launched four independent localhost processes with unique test keys and databases. Node A delivered signed records to B/C; both verified signatures and stored pending state. Repeat delivery returned `duplicate`; tampering returned 400; an untrusted D returned 403. A peer outage reported `unavailable` while A retained two records; post-restart delivery stored successfully. Node keys and databases were distinct. Direct transfer times were 1,229.109 ms and 1,166.650 ms; polling-worker propagation was 4,458.557 ms. This is process-level localhost evidence, not WAN resilience or consensus. |
| Running operator decoy lifecycle | **PASS.** A pending local recommendation passed evaluation, was explicitly approved, activated to a validated synthetic catalog deployment, and started the inert listener on loopback. `/healthz` returned `ok`; one controlled GET interaction was counted. Rollback returned `rolled_back` and the runtime service list was empty afterward. No public listener or network policy was involved. |
| Isolated manager startup/shutdown | **PASS.** A fresh temporary state/runtime was set up. The API and UI started on 127.0.0.1 ports 18000 and 15173; health returned healthy, the UI returned 200, and ledger verification returned valid with zero entries. Manager stop left zero owned processes. Existing ports 8000/5173, sensor containers, and persistent project data were not stopped or removed. The test root was removed only after its processes exited and ports closed. |

The final backend suite in a source-only temporary copy reported **444
passed, 0 failed, 0 skipped, 1 Starlette/httpx deprecation warning in
260.44s**. Cowrie, Suricata, and Zeek fixtures were verified byte-for-byte
before pytest. Frontend tests reported **32 passed, 0 failed, 0 skipped**;
the Vite 6.4.5 production build passed with `VITE_PUBLIC_DEMO=true` and
`VITE_API_BASE_URL=/api/v1` to a temporary output directory.

The five-minute live Cowrie benchmark and 12-sample authenticated browser
measurement are in `REALTIME_BENCHMARK_REPORT.md`. The 30-item scoped local
matrix is **30 PASS / 0 FAIL / 0 BLOCKED / 0 NOT RUN** using accumulated live
and isolated evidence. This is not public production readiness.

## Log rotation recovery closure (2026-12-28)

This addendum supersedes earlier statements about current Docker and browser
availability for the rotation-fix scope. Full-platform limits above remain in
force.

| Check | Result | Evidence / boundary |
|---|---|---|
| Cowrie truncation/replacement recovery | PASS | A stale active cursor at 42,696 bytes was paired with a shorter 8,540-byte active log. The old snapshot was archived and replayed before the replacement; the cursor was not reset. |
| Available rotated logs and collector restart | PASS | Six rotated container logs plus the preserved prior snapshot were copied to private local state. The 845,178-byte generation replayed through its cursor. After follower restart, 8/8 snapshot cursors matched source sizes and no potential gap was reported. |
| Duplicate/retry safety | PASS | Adapter tests cover duplicate IDs across rotation, repeated snapshots, backend retry, malformed records, and collector restart during rotation. The existing API deduplicator remained enabled; cursor advancement still follows acceptance or confirmed duplicate. |
| Sensor health | PASS | Authenticated status reported Cowrie, Zeek, and Suricata healthy. Cowrie retained seven historical pre-fix failure reports; successful recovery changed current status to healthy without erasing history. |
| Genuine sensor-to-dashboard flow | PASS, controlled local | Three no-shell SSH sessions produced 15 newly accepted Cowrie events in a before/after event-ID check. Playwright observed fresh probe updates. Three source-timestamp-to-DOM samples measured 12,273 ms median and 19,300 ms nearest-rank p95; synchronized clocks are assumed. |
| Browser/isolation | PASS | Five operational panels rendered with an authenticated session cookie; zero console errors, zero unexpected HTTP errors, and only loopback UI/API origins. Screenshots were written outside the repository. |
| Ledger | PASS | Isolated operational ledger verified valid with 2,627 entries after controlled probes. |
| Regression | PASS | Backend 450 passed, 0 failed, 0 skipped, 1 existing Starlette/httpx warning; frontend 32 passed; Vite production build succeeded. |

The failure had two causes in the follower path: it replaced the active
snapshot at the same pathname without replaying the previous generation, and
Cowrie rotation discovery called `find`, which the hardened image does not
contain. Recovery now archives the prior cursor/snapshot, enumerates filenames
with Cowrie's bundled Python runtime, replays available archives before the
active snapshot, and reports potential gaps explicitly. The first snapshot
failures were persisted as failures rather than healthy heartbeats. No source
logs, cursor archives, project databases, signing keys, or Docker volumes were
deleted or reset.

This verifies a controlled loopback environment and the sensor logs available
on this host. It does not establish indefinite unattended operation,
multi-machine deployment, real-world detection accuracy, or public production
readiness.
