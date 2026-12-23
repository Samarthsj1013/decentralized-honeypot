# DAHIN local operational benchmark

**Final closure run:** 2026-12-24
**Environment:** Windows, Docker Desktop Engine 29.9.3, loopback-only Cowrie
lab with Zeek and Suricata sidecars
**Artifacts:** ACL-protected `%LOCALAPPDATA%\DAHIN\Realtime`; no raw sensor
logs or local tokens are stored in this repository.

## Final five-minute live Cowrie workload (2026-12-24)

The benchmark used a new cursor at the current log tail while the normal
authenticated telemetry follower remained active. A controlled loopback-only
probe was repeated during the five-minute measurement. Results count actual
Cowrie log records observed by the adapter; confirmed duplicates are
separated from newly accepted benchmark requests.

| Measurement | Observed result |
|---|---:|
| Requested / measured duration | 300 / 301.157 s |
| Log records observed / forwarded attempts | 255 / 255 |
| Newly accepted by benchmark POST | 65 |
| Confirmed duplicates (follower had already accepted) | 190 |
| Missing or failed/unaccounted | 0 |
| Loss by confirmed-accounting denominator | 0 / 255 (0.0%) |
| Accounted records per second | 0.847 |
| Ingestion request p50 / p95 | 38.047 / 264.544 ms (255 samples) |
| Authenticated API visibility p50 / p95 | 230.335 / 298.404 ms (255 samples) |
| SSE delivery p50 / p95 | 219.048 / 276.015 ms (65 newly accepted samples) |
| Backend process CPU mean across sampled non-empty windows | 81.986% (18 windows) |
| Backend process peak RSS | 213,045,248 bytes (about 203.1 MiB) |
| Browser sensor-timestamp-to-dashboard DOM p50 / p95 | 12,422.5 / 31,669 ms (12 samples) |

This bounded local workload is not a capacity or production SLO test. CPU is
`psutil.Process.cpu_percent()` sampled after non-empty adapter batches; it is
process CPU, not whole-host utilization. Zero loss means every observed log
record was accepted or confirmed duplicate; there is no independent packet
denominator. The concurrent follower explains the 190 duplicate attempts.
Browser timing uses the sensor event timestamp and assumes synchronized local
clocks. It includes sensor log creation, follower forwarding, and dashboard
update time. Cowrie updates arrive over SSE; API visibility and SSE p95 were
below 300 ms, so these measurements do not isolate an avoidable dashboard
polling delay. No UI change was made based on this measurement alone.

The reproducible benchmark dependency is `psutil>=6.1,<8.0` in
`backend/requirements.txt`; version 7.2.2 was installed into the project
virtual environment for this run.

## Earlier 30-second controlled live sensor workload (2026-12-23)

The acceptance runner began a new Cowrie cursor at the live log tail, then
generated bounded no-shell authentication probes inside the existing Cowrie
container. The normal telemetry follower was active concurrently with the
benchmark adapter. The timed window was 30 seconds.

| Measurement | Observed result |
|---|---:|
| New genuine log records observed | 30 |
| Accepted by benchmark POST | 1 |
| Confirmed duplicates (already delivered by normal follower) | 29 |
| Missing or failed/unaccounted | 0 |
| Reported loss | 0.0, using confirmed-accounting denominator |
| Records/s | 0.961 (30 accounted attempts divided by measured elapsed time) |
| Ingestion request p50 / p95 | 30.253 / 130.705 ms, 30 samples |
| Authenticated API visibility p50 / p95 | 118.403 / 230.692 ms, 30 samples |
| SSE delivery | 96.316 ms, 1 newly accepted event sample |
| Browser DOM update after sensor event | p50 9,217 ms; nearest-rank p95 13,887 ms, 3 samples |
| Backend CPU / RSS | Unavailable; `psutil` was not installed and no values are inferred |
| Restart recovery | 52.515 s for controlled sensor/backend/follower recovery |

The earlier dashboard timing used sensor event timestamps and local browser time and assumed synchronized clocks. Its three-sample p95 is small-sample evidence. The 30 records were a controlled burst, not sustained capacity or an attack workload. The normal follower consumed most records first, so benchmark latency was predominantly duplicate-request handling. Zero loss means the adapter accounted for observed records as accepted or confirmed duplicates; there is no independent sensor-side sequence proving every possible packet became a record. This is not a real-world effectiveness measurement.

## Cross-source restart evidence

One integrated recovery run restarted Cowrie, the Zeek and Suricata sidecars,
the backend, and the telemetry follower. Each source produced new event IDs;
recent sensor heartbeats returned; persistent cursor checkpoints advanced;
an exact replay for each source was confirmed duplicate; the ledger verified
valid with 2,612 entries. The source-specific observed new IDs were Cowrie 31,
Zeek 13, and Suricata 33. The API event listing is capped/windowed, so its
before/after displayed count can decrease as rows roll out of the view; new
IDs, cursor movement, duplicate responses, and ledger integrity are the
recovery evidence.

## Browser measurement correction

The first integrated run revealed negative SSE latency because the stream
queue contained pre-request replay records. The measurement now ignores a
matching SSE event observed before request start and only counts SSE for a
newly accepted event. The regression tests passed, and the final integrated
run recorded a non-negative SSE sample. Duplicate responses do not imply a
new SSE broadcast.

## Reproduction

Run from the repository root in the authorized Windows user session with
Docker Desktop and existing local setup configured:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\dahin-acceptance.ps1 `
  -FullSensors -RunBrowser -RunBenchmark -RunRecovery `
  -BenchmarkDurationSeconds 30 -RecoveryWindowSeconds 10
```

The command leaves pre-existing managed services running. Full sensor
topology, safe shutdown, and evidence directory are described in
[`REALTIME_DEPLOYMENT_GUIDE.md`](REALTIME_DEPLOYMENT_GUIDE.md).
