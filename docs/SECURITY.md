# Security model and deployment notes

## Trust boundaries

- Telemetry is untrusted data. Parsers bound record sizes and project selected
  fields. The backend does not execute commands, payloads, or uploaded files.
- Telemetry ingestion requires its own bearer token of at least 32 bytes.
  Other `/api/v1` routes use optional shared reader/admin tokens. With neither
  token configured, development mode is open. Set `HONEYPOT_ENV=production`
  and configure tokens before any non-loopback exposure.
- Reader and admin tokens must be different values. A misconfigured short or
  identical pair fails closed. The admin token can read and mutate; the reader
  can only use safe methods. These shared credentials do not identify users.
- Credentialed CORS permits only configured exact HTTP(S) origins; wildcard
  origins, paths, user info, queries and fragments are rejected. In
  `production`, `HONEYPOT_CORS_ORIGINS` must be explicitly configured and every
  origin must use HTTPS; loopback HTTP defaults are development-only. CORS is
  not authentication. Use TLS and a managed access-control layer outside the
  local prototype.
- The dashboard exchanges the operator-entered admin token for a 30-minute
  server-side session. Its cookie is `HttpOnly`, `SameSite=Strict`, scoped to
  `/api/v1`; mutating requests require a CSRF header token. Login is origin
  checked against configured CORS origins, limits login JSON to 1 KiB, and
  throttles five failed attempts per source IP over 15 minutes in process-local
  state.
  Logout invalidates the server-side session. The session store is per process;
  restart invalidates sessions, and it is not shared across workers.
- Development mode with neither API token configured remains explicitly open
  for compatibility and is labeled in the UI; the login screen is skipped.
  Production must configure tokens and cannot use this open-mode path.
- Production must set `HONEYPOT_SESSION_COOKIE_SECURE=true` and use HTTPS.
  Local HTTP mode leaves `Secure` off, so bind the UI and API under the same
  loopback hostname (`127.0.0.1` or `localhost`). The admin bearer token is
  entered at runtime and is not included in Vite build variables or browser
  storage. It is still present in page memory during sign-in.
- The optional node operations panel obtains node data through the backend
  endpoint `/api/v1/network-node/dashboard`. Configure
  `HONEYPOT_NODE_DASHBOARD_URL` and `HONEYPOT_NODE_DASHBOARD_TOKEN` only in the
  backend process. The proxy uses a fixed summary path, short timeout, no
  redirects, and a response-size limit. Remote dashboard and intelligence
  collector URLs must use HTTPS; plain HTTP is accepted only for loopback
  addresses used by local development. The peer registry applies the same
  rule to outbound node URLs. This prevents backend-held bearer tokens from
  being sent to remote services over cleartext HTTP. Never expose either
  value through a `VITE_` variable.
- The public placement service uses `app.public_demo:app`, not the operator
  application. Its route allowlist contains only `/healthz` and
  `GET /api/v1/public-demo`; operational authentication, ingestion,
  administration, ledger, and replication paths return not found. The public
  React sandbox uses in-memory browser state and does not issue those
  operational mutations. This is an anonymous read-only showcase, not a
  protected operator dashboard.
- Session role is administrator; existing bearer roles remain administrator
  and read-only reader. There are no individual accounts, MFA, identity
  provider, per-user audit, persistent session store, or distributed login
  throttling. This is safer local browser handling, not a production IAM
  substitute.
- Node publisher keys are trusted only when provisioned in the node's local
  registry. Replacement keys begin pending and require explicit activation
  after an out-of-band SHA-256 fingerprint comparison. Revocation is an
  explicit, irreversible local-admin action and causes records from that key
  to be marked revoked. This is not automated key distribution, and publisher
  key possession is not proof of organizational/legal identity.
- Strategy-sharing keys use a separate application trust map. That subsystem
  still has no staged key-rotation or revocation API; update its trusted-key
  configuration out of band and restart the application. It does not reuse
  node keys or the ledger checkpoint key.
- Node-local key rotation requires generating a new key out of band, changing
  the private-key path and key ID in that node's configuration, and restarting
  it against the same node database. Receivers must stage and activate the new
  public key separately. Old key material is never sent to peers; local public
  key history is retained for historical signature verification.
- Configure exact dashboard CORS origins; CORS is not authentication. Node
  dashboard credentials stay in the backend proxy configuration.
- The ledger checkpoint key is local and generated/loaded by application
  initialization. Protect its file separately; do not reuse it as a strategy
  publisher identity. A local signature does not provide an independent
  timestamp or remote witness.
- SQLite stores are local files. Use restrictive filesystem permissions,
  backups, and tested recovery procedures. Tests that import application
  modules can initialize SQLite and a checkpoint key; use the temporary-copy
  procedure in [Testing](TESTING.md).
- `joblib.load` deserializes Python model artifacts. Model files must come only
  from a trusted operator-controlled source and must not be uploaded or
  replaced by untrusted users.

## Known controls and gaps

Implemented controls include bounded telemetry bodies/JSON, strict telemetry
envelopes, deterministic external-event deduplication, parameterized SQL,
separate SQLite stores, safe event projections for live updates, signed and
validated strategy records, and a local hash-chain integrity check. The
Zeek/Suricata/Cowrie file clients send only to their explicitly configured
collector and refuse redirects to prevent credential forwarding. Interaction
generation failures return a stable generic API message rather than raw
exception text that could reveal local storage details.

The application has no per-user accounts, persistent or distributed session
store, distributed login throttling, centralized secret manager, automated
distributed trust/revocation, or production-grade multi-tenant isolation. Do
not expose it directly to the public internet. Use an authenticated reverse
proxy, TLS, strict network isolation, resource limits, monitoring, and an
operational incident-response process for any controlled lab deployment. The
included Cowrie Compose configuration binds to loopback by default and uses an
internal network; do not casually change that exposure.

## Data handling

Cowrie usernames are replaced at ingestion with deterministic SHA-256
references salted by the configured sensor ID; this prevents the raw username
from appearing in event/ledger API payloads but is pseudonymization, not
anonymization, and common names may be guessed. Raw Cowrie source logs may
contain passwords and commands; keep them access-restricted and outside Git.
Suricata templates omit packet payloads and strip HTTP query/fragment values.
Shared strategy records omit actor/event identifiers, raw events and free-text
rationale.

The public snapshot's research section contains bounded aggregate counts and
model/experiment metrics only. The CyberLab sample is a public third-party
Cowrie archive, but its raw logs can contain sensitive session data and are
kept outside the repository. The processor hashes session identifiers only
for in-memory duplicate detection and does not export raw identifiers or text.
Because the sample has no trusted behavioral labels, accuracy/precision/
recall/F1 are unavailable. Synthetic holdout scores and simulated engagement
must be presented with their generator limitations, not as live detection or
field effectiveness.

Only explicitly named sanitized JSON summaries under `experiments/results/`
are allowlisted by `.gitignore`; raw datasets, feature-model binaries, local
databases, private keys, logs, and environment files remain excluded. Review
the exact staged file list before any future commit.

Node intelligence is an indicator claim, not verified ground truth. Imports
are time-bounded to 30 days, retain publisher/key/source provenance, remain
pending until an operator approves or rejects them, and write local audit
events. The displayed confidence score is a disclosed heuristic of the signed
aggregate observation count only. Duplicate and classification-conflicting
indicators are retained and linked for review. No intelligence action blocks
traffic or automatically changes deception policy.

`HONEYPOT_AUTO_PROFILE_ENABLED` defaults to false. When enabled, the API
schedules aggregate profile recomputation only after a new external event is
durably ledgered and the minimum source-IP observation threshold is met.
Recomputation is limited to one run per source every 10 seconds by default;
operators can configure a bounded 0–300 second interval.
Recompute failures are recorded with bounded status codes and do not undo the
accepted event. The analysis table stores a one-way event reference and counts;
it does not store source IPs, raw payloads, or external event IDs. A configured
synthetic-trained model is required. The feature does not auto-evaluate,
approve, or activate recommendations.

The dashboard's SSE `Live` status is an API-stream connection indicator, not
a sensor-health signal. The separate authenticated sensor heartbeat API
records last-seen status for adapters that report; after 30 seconds they are
shown as stale. This is a self-reported ID under a shared ingestion token, not
hardware identity or an expected-sensor allowlist. Silence for a never-seen
sensor cannot be detected.

Synthetic catalog activation requires a passed local simulation and separate
administrator approval. It inserts only validated synthetic assets into the
local decoy catalog; it starts no listener and changes no firewall or network
rule. Rollback marks the deployment inactive and hides its assets from the
active catalog while retaining records and audit entries. This is not a real
service deployment. The new SQLite tables are additive and created with
`CREATE TABLE IF NOT EXISTS`; tests use isolated database copies.

The Cowrie polling script requires an explicit loopback API URL, bearer-token
environment variable, and fixed Cowrie container log path. It copies raw source
logs to a local path outside the repository, which may contain attacker
submitted secrets; operators must restrict that directory. Cursor advancement
occurs only after acceptance or a confirmed duplicate. Log rotation/truncation
stops processing pending operator review.

The node sync worker reads one node's configured private key locally but never
serializes it. It sends locally published signed records only to enabled,
configured peers; successful deliveries are skipped on later polls, while
failed transfers are retried. Imported records are not forwarded. This worker
does not authenticate human organization identity or provide consensus.

## Final public-demo route check (2026-11-28)

The current-source `app.public_demo:app` was exercised on loopback with an
isolated temporary SQLite path and an exact local Vite origin. `/healthz` and
`GET /api/v1/public-demo` returned 200; event, telemetry-ingest, evaluation,
and ledger routes, method violations, and a query-string variant returned 404;
an unapproved Origin returned 403. A public-config Vite build using an empty
env directory had no match for the bounded private-key/bearer-token/admin
token pattern scan. This verifies the configured showcase boundary for this
run; it is not a general secret scan, penetration test, or review of the
operational application's deployment security.
