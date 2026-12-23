# DAHIN Real-Time Security Audit

## 2026-12-23 operational recheck

- Docker context `desktop-linux` and Engine 29.9.3 were verified through the
  approved local Windows execution path. Sensor containers share only the
  Cowrie lab network namespace; Cowrie SSH remains loopback-bound. No public
  listener, firewall rule, or Docker permission was added.
- The admin-authenticated Playwright session rendered the operational
  dashboard. Captured request origins were `127.0.0.1:5173` and
  `127.0.0.1:8000`; the optional node dashboard returned 503 because it was
  not configured. No browser console errors were observed. No token or
  authorization header was copied into repository artifacts.
- Repeated source records were exact duplicates: 29/30 benchmark deliveries
  were confirmed duplicates due to the normal follower processing the same
  log concurrently. The benchmark reported these separately from accepted
  records; all 30 were accounted for. The restart test replayed one exact
  record per source and verified no ledger append.
- The benchmark's stale SSE replay issue was corrected by discarding matching
  IDs observed before the measured POST and measuring SSE only for an
  accepted new event. Tests and final browser/benchmark acceptance passed.
- Operational access still uses a shared bearer/session boundary, sensor
  heartbeats are self-reported, alerts can be process-local, SQLite is
  single-host, and no penetration test or remote deployment audit was run.
  Keep operational services on loopback/private lab networks. Do not infer
  trust, malicious intent, or detector effectiveness from these checks.

## Closure review update (2026-12-22)

- Fixed a demonstrated local browser integration defect: authorization was
  outermost, so unauthenticated session 401 responses omitted the allowed
  `Access-Control-Allow-Origin` header. CORS is now registered as the outer
  middleware and a regression test asserts the exact loopback origin and
  credential header. No wildcard or public origin was added.
- Browser verification captured only local API/UI request origins and emitted
  no JS/console errors. Expected session-bootstrap 401 and optional node
  dashboard 503 are distinguished in the browser report.
- The PowerShell manager uses a DACL-restricted LocalAppData state directory,
  never logs tokens, refuses occupied untracked ports, validates PID executable
  path/start time before stopping processes, and does not remove files/volumes.
- Playwright is a development-only test dependency. `npm install` reported two
  dependency advisories; a later `npm audit --omit=dev` request could not reach
  the registry audit endpoint, so current advisory details were not retrieved.
  Do not claim a clean dependency audit.
- No external sensor execution, WAN node traffic, database/key reset, public
  port binding, or privilege change occurred. Docker is inaccessible through
  the current default engine pipe; Zeek and Suricata executables were absent.

**Scope:** new Cowrie polling, event-triggered profile work, synthetic catalog
activation, node synchronization worker, and their integration points.

## Controls verified in source/tests

- Telemetry ingestion requires its own configured bearer token with a
  minimum length, performs constant-time comparison, rejects oversized or
  malformed JSON, and validates a strict normalized model.
- Telemetry is inert data. The Cowrie parser projects allowlisted fields;
  credentials and command contents are omitted, and neither the adapter nor
  dashboard executes telemetry.
- Event identity is deduplicated on source system, sensor ID, and external
  event ID. Conflicting reuse is rejected. Ledger persistence precedes the
  in-memory event update.
- The Cowrie follower accepts only a loopback API URL, reads a named token
  environment variable, copies one fixed container log path, writes snapshots
  and cursors outside the repository, and does not advance the cursor until an
  event was accepted or confirmed duplicate.
- Transient forwarding failures retry with bounded delay; malformed records,
  truncation, and prefix changes stop processing for operator review.
- The heartbeat route is excluded from generic operator-mutation authorization
  only so its adapter can authenticate with the dedicated telemetry bearer
  token. The route still checks that token with constant-time comparison;
  sensor listing remains behind the configured read/admin API access control.
- Profile automation is opt-in, thresholded, rate-limited to one analysis per
  source every 10 seconds by default, and does not change event acceptance if
  model analysis fails. Its audit table stores a truncated one-way event
  reference and aggregate counts only.
- Decoy catalog activation requires both passed evaluation and explicit
  approval; bundle validation is rerun. Rollback is auditable and removes
  assets from the active API catalog. No host listener or network policy is
  changed.
- The node worker reads its own configured key locally and only sends local
  publications to enabled configured peers. Imported records are not relayed;
  HTTPS is required for remote bearer-token transports. No key material is
  emitted in summaries.
- Backend tests use source-only temporary copies, isolated temporary stores,
  and test-generated keys. The public demonstration service remains separate.

## Residual risks and controls required before operational exposure

- Operational auth is shared bearer/session auth, not individual identity or
  RBAC. Keep the service on loopback or behind a separately reviewed access
  gateway; do not expose it directly to the public internet.
- Sensor health is a self-reported heartbeat under the shared telemetry token.
  It does not establish hardware identity, prove log delivery, or identify
  expected sensors that have never reported. The frontend `Live` indicator
  means SSE-to-API connectivity only; the separate sensor status view is based
  on heartbeat recency.
- A prefix change is treated as possible truncation/rotation and stops the
  collector. Operators must inspect logs before changing cursors.
- Cowrie's original log may contain attacker-provided secrets. Restrict the
  container volume and local snapshot/cursor directory; the adapter's
  normalized events are safer than the original log.
- SQLite stores are local, single-host persistence. Backups, encryption at
  rest, multi-process write behavior, disk exhaustion, and recovery objectives
  need deployment-specific planning.
- Node bearer transport is only encrypted with HTTPS for remote peers. The
  current measured demo used loopback HTTP and is not a remote deployment.
- Alert state is process-local and no durable alert acknowledgement/audit
  workflow was added here.
- No rate limit or resource budget was added to the global telemetry API;
  ingestion tokens must remain private and network access restricted.
- Live Zeek/Suricata, browser visual behavior, penetration testing, dependency
  vulnerability assessment, and production deployment security were not
  performed.

No public ports, host-wide firewall rules, signing keys, or production secrets
were changed for this work.

## Final acceptance run

The final isolated backend and frontend regression suites passed (416 backend
tests, 31 frontend tests) and the Vite production build succeeded. This is
regression evidence, not a penetration test. The operational API and Vite
smoke-check were bound to loopback in an isolated temporary source/data copy;
both returned HTTP 200. The existing public service configuration was not
changed. Docker named-pipe access was unavailable to the current execution
identity, browser rendering could not be inspected, and no live Zeek/Suricata,
decoy listener, or public operational endpoint was tested. Keep the real-time
API, peer credentials, and sensor ingestion token private and loopback-only.
## Recovery-run findings (2026-12-05)

- Read-only Docker access required the local privileged execution context.
  It showed the existing Cowrie container had no host-published port; no port
  or Compose configuration was changed. No Zeek/Suricata images or host
  binaries were installed, and no image download was attempted.
- A follower cursor bound to a different API URL failed closed and did not
  advance. The same-origin retry resumed from the saved offset. Cursor files
  and raw log snapshots stayed in a restricted temporary data folder.
- Existing sensor data-directory ACLs are validated without mutation. A
  concrete bug that referenced the Windows user SID only in the new-directory
  branch was corrected.
- The optional listener only binds `127.0.0.1`, only serves GET `/` and
  `/healthz`, uses bounded escaped synthetic fields, records a minimal read,
  and offers authenticated API start/rollback/shutdown. It is not a production
  honeypot service.
- Headless browser tests did not reach the web app because both installed
  Chromium browsers failed at GPU process startup. No browser console/network
  security claim is made from this run.

## Recheck (2026-12-22)

The isolated decoy start route now probes `GET /healthz` over IPv4 loopback
before returning a healthy result. Deployment responses distinguish the
persisted catalog approval from process-local listener state; the UI uses the
reported listener field rather than inferring it from catalog activation.
The focused authenticated API test and full backend suite passed. This is a
bounded local correctness check, not a penetration test.

The current elevated, read-only Docker recheck selected `desktop-linux` but
could not connect because `npipe:////./pipe/dockerDesktopLinuxEngine` was not
present. The browser helper reported its access host unavailable; no new
browser console/network evidence exists. The loopback-only operating boundary
and all existing credentials/settings were left untouched.
