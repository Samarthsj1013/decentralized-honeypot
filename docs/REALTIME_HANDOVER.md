# DAHIN real-time operations handover

**Verified:** 2026-12-24
**Branch:** `dahin-realtime-ops`
**Git operations:** none; no staging, commit, push, merge, tag, or deployment.

## Final scoped acceptance

The local loopback prototype's 30-item acceptance matrix is **30 PASS / 0
FAIL / 0 BLOCKED / 0 NOT RUN**. This is local evidence, not operational
production readiness.

- Cowrie, Zeek, and Suricata produced genuine records in the isolated
  loopback sensor lab. The authenticated follower normalized and persisted
  the records, deduplicated retries, and exposed updates to the dashboard.
- The four-process peer demonstration passed over localhost HTTP. Two trusted
  peers stored valid signed records as pending; repeated delivery was
  idempotent; tampering returned HTTP 400; an untrusted publisher returned
  HTTP 403; peer downtime was reported and delivery succeeded after restart.
  Node keys and SQLite stores were independent.
- A local recommendation passed evaluation and explicit approval. Its
  synthetic bundle activated as an inert `127.0.0.1` HTTP listener, passed
  `/healthz`, recorded one controlled read, and was rolled back; the listener
  was stopped afterward.
- A fresh manager-owned environment was set up under `%TEMP%`, started on
  alternate loopback ports, health/ledger checked, and stopped. Existing
  services were not stopped.
- Backend: **444 passed, 0 failed, 0 skipped, 1 Starlette/httpx deprecation
  warning** in 260.44 seconds. Frontend: **32 passed**. Vite 6.4.5 production
  build passed. See `REALTIME_TEST_REPORT.md`.
- A five-minute controlled Cowrie run observed 255 records: 65 accepted,
  190 confirmed duplicates, 0 unaccounted. Backend process CPU averaged
  81.986% across 18 non-empty samples; peak RSS was 213,045,248 bytes.
  Ingestion/API/SSE p95 values were 264.544/298.404/276.015 ms. The browser
  run measured 12 sensor-timestamp-to-DOM samples, median 12,422.5 ms and
  nearest-rank p95 31,669 ms. These are local bounded measurements, not
  capacity claims. See `REALTIME_BENCHMARK_REPORT.md` for definitions.
- Browser screenshots are outside the repository at
  `%LOCALAPPDATA%\DAHIN\Realtime\closure-browser-20261224`; four desktop and
  mobile Playwright runs rendered five panels, had no JS/console errors, and
  contacted only the local dashboard/API origins.
- Final authenticated API check after the controlled workload reported
  health `healthy`, ledger `valid=true` with 5,068 entries, and three recent
  sensor heartbeats. Cowrie, Zeek, and Suricata containers plus backend,
  frontend, and follower were left running.

The older `dahin-acceptance.ps1` run's 17 PASS / 3 NOT RUN count predates the
separate closure checks above. The harness itself was not changed to execute
those operator-specific actions. The three criteria were completed with the
explicit evidence summarized here and in `REALTIME_FINAL_ACCEPTANCE.md`.

## Start, inspect, and stop

From the repository root in the authorized Windows user session, use the
loopback-only manager. It keeps local tokens, data, logs, and cursors outside
the checkout:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 setup
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 start `
  -Mode full -StartCowrie -StartSensorLab -RunSensorProbe `
  -ZeekLogPath (Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime\telemetry\zeek\conn.log') `
  -SuricataEvePath (Join-Path $env:LOCALAPPDATA 'DAHIN\Realtime\telemetry\suricata\eve.json')
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 status
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 verify
```

Dashboard: `http://127.0.0.1:5173`
API: `http://127.0.0.1:8000`

After the operator is finished, stop only manager-owned services:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin.ps1 stop
```

Do not use `docker compose down -v`; named sensor volumes hold logs. The
manager does not stop unrelated/untracked listeners and preserves databases,
keys, cursors, and logs.

## Three resume bullets

- Built a passive telemetry pipeline that ingests genuine controlled Cowrie,
  Zeek, and Suricata output through bounded adapters, bearer-authenticated
  APIs, deduplication, SQLite persistence, and a local hash-chain ledger.
- Implemented a React operational dashboard with SSE event updates and
  persisted sensor, incident, and behavioral-profile views; verified it in
  desktop/mobile Playwright runs against loopback-only services.
- Prototyped signed Ed25519 threat-intelligence exchange among isolated local
  nodes and a reversible, operator-approved synthetic HTTP decoy lifecycle;
  neither feature is consensus nor autonomous network enforcement.

## One-minute technical explanation

DAHIN is a local security-research prototype. Cowrie, Zeek, and Suricata
adapters normalize bounded records and send them to an authenticated FastAPI
ingestion path. The backend deduplicates events, persists them through its
SQLite event/ledger path, correlates selected evidence into alerts/incidents,
and pushes dashboard refreshes over SSE. A synthetic-data-trained profile
model and deterministic rules support reviewable recommendations. An
operator can explicitly approve a validated synthetic bundle and start one
inert loopback HTTP demonstration, then stop and roll it back. A separate
localhost multi-process demo exchanges Ed25519-signed intelligence records
with explicit peer tokens and independent stores. The measurements are from
controlled local workloads; they do not establish real-world accuracy,
multi-machine availability, consensus, or production defense effectiveness.

## Boundaries

There are no trusted real-world classifier labels, public operational
deployment, authenticated organization identity, WAN peer resilience,
distributed consensus, automatic blocking, or autonomous decoy deployment.
Peer heartbeats are self-reported. Sensor-to-DOM timing assumes synchronized
local clocks and includes sensor log emission and forwarding; it is not a
pure frontend render metric. The optional decoy is a fixed-content loopback
demo, not an SSH honeypot or network policy. Keep operational services off
public interfaces.
