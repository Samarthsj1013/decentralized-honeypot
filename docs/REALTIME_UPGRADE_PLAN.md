# DAHIN Real-Time Operational Upgrade Plan

**Working branch:** `dahin-realtime-ops`
**Checkpoint date:** 2026-12-04
**Scope:** local, controlled operational demonstration. This plan does not
claim production readiness, public exposure, consensus, or real-world defense
effectiveness.

| Phase | Current result | Evidence / boundary |
|---|---|---|
| Audit and baseline | Complete | Existing telemetry, storage, auth, SSE, profiling, incident, decoy, and node services were inspected. Baseline before the current milestone was 404 backend tests. |
| Cowrie continuous collection | Demonstrated locally | Existing loopback Cowrie container and `deploy/cowrie/follow-cowrie.ps1` forwarded 15 records per controlled probe into an isolated API. Cursor replay returned 15 duplicates. Log identity changes stop collection without advancing past unaccepted data. |
| Operational dashboard updates | Implemented; visual check pending | Authenticated SSE carries event, Cowrie, alert, incident, profile-refresh, and sensor-heartbeat events. `/telemetry/sensors` exposes a 30-second recent/stale view for sensors that reported. IDs are self-reported by holders of the shared ingestion token. Automated frontend tests and build passed; visual browser verification of this operational dashboard was not performed in this milestone. |
| Zeek and Suricata live input | Not verified | Their parsers/adapters and fixtures exist. No Zeek or Suricata executable was available in the observed environment; no live packet monitor was started. |
| Behavioral analysis | Opt-in and locally demonstrated | New accepted external events can trigger profile recomputation after a three-event source threshold. A synthetic-trained model is required. A per-source 10-second cooldown is the default. This does not retrain a model or automatically approve a recommendation. |
| Adaptive deception | Local catalog only | A passing evaluation and explicit approval can add validated synthetic decoys to the API catalog; rollback hides them and retains audit records. No listener, container, firewall, or network service is deployed. |
| Peer synchronization | Continuous worker added; local prototype | `app.network.sync_worker` polls enabled, configured peers, sends local publications, skips confirmed successes, and retries failures. Three-node signed localhost replication also passed. No remote multi-machine or consensus claim. |
| Security and validation | Complete for this local scope | Dedicated telemetry bearer authentication, bounded schemas, deduplication, ledger persistence, synthetic-only deployment gate, and isolated tests remain enforced. Public deployment was not changed. |
| Operational deployment | Not authorized / not ready | No operational service was deployed. Use loopback and isolated stores only. Remote operation still requires TLS, access controls, durable operational storage, monitoring, and incident-response procedures. |

## Exit criteria still open

- Sensor heartbeat is tested at the API/storage and frontend event-handler
  levels and was exercised through the current Cowrie CLI over loopback HTTP
  using an existing 30-record Cowrie log replay. Sensor status became `recent`
  after the authenticated heartbeat. It is not hardware identity or an
  allowlist of expected sensors; a sensor that never reported is absent. The
  live-feed `Live` indicator refers only to browser SSE connectivity.
- Verify the operational React dashboard in a browser while genuine events
  arrive; automated component/API tests do not prove visual rendering.
- Run live Zeek and Suricata in an authorized isolated network and verify
  packet visibility before claiming those integrations are operational.
- Measure event loss, throughput, event-to-dashboard latency, and recovery
  from sensor/API restart with timestamped instrumentation.
- If approved later, design a restricted runtime for real decoy listeners;
  the current activation is a reversible synthetic catalog state only.
- Complete a deployment-specific threat review before any non-loopback
  operational deployment.

See [`REALTIME_IMPLEMENTATION_STATUS.md`](REALTIME_IMPLEMENTATION_STATUS.md),
[`REALTIME_CHECKPOINT.md`](REALTIME_CHECKPOINT.md), and
[`REALTIME_TEST_REPORT.md`](REALTIME_TEST_REPORT.md) for implementation and
observed evidence.

## Verification addendum (2026-12-04)

The current full backend suite passed **415 tests** (0 failures, 0 skipped,
1 existing Starlette/httpx warning); all three required sensor parser fixtures
were length-verified in a fresh source-only copy before execution. Frontend
tests passed **31/31**, and the operational-config Vite production build
succeeded. The existing Docker Engine and Cowrie container were reachable via
an authorized read-only local check. The sensor-heartbeat API and UI refresh
are covered by tests, but no live heartbeat or browser visual check occurred
after their addition. See the checkpoint for exact scope, references, and
remaining gaps.

## Final acceptance rerun (2026-12-04)

After the polling-worker demo was integrated, the complete backend suite first
reported 413 passed and 3 failed because an older node demo test expected one
publisher-local record while the updated scenario correctly retained two. The
test now checks the measured value against the demo's explicit expected count.
The fresh isolated rerun returned **416 passed, 0 failed, 0 skipped, 1
warning in 237.01s**. The focused worker/fanout tests returned **6 passed**.
Frontend tests returned **31 passed** and the Vite production build succeeded.

The completion verdict remains **partial**: browser automation could not
activate the available minimized Chrome window; this run only confirmed
isolated API health and Vite shell HTTP 200. Fresh Cowrie records were accepted
from an updated log snapshot, but continuous Docker-to-API forwarding was not
fully verified under the restricted execution identity. Live Zeek and
Suricata, real listener deployment, sustained operational performance, and
end-to-end sensor/backend restart acceptance remain incomplete. See
[`REALTIME_FINAL_ACCEPTANCE.md`](REALTIME_FINAL_ACCEPTANCE.md).
