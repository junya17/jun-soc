# v0.2 architecture
CLI explicit --live and port allowlist → independent local GET-only poller thread per selected source → strict JSON/type/timestamp/size checks → normalize only fixed event types and numeric/enum evidence → existing transactional SQLite writer and cases → authenticated browser/API. No direct collector initiation, no external network.
DEMO store and LIVE store are different database files. Real-world provenance is not independently verified; source-reported mode is untrusted. Different source instances should use different data directories. Source status is based on upstream monitor status and timestamp freshness, not HTTP connection alone. Source failures affect status, not evidence classification or case resolution.
Wi-Fi history + anomalies are separate reads: match by sample ID and timestamp, skip unmatched rows and report count. ARP /events limited to 50 and /monitor only newest heartbeat. No complete historical capture claim.
Evidence minimization removes raw ARP payloads, analysis, device addresses and unrelated fields; measured RSSI/noise/SNR/alert value, count, severity, timestamp and pseudonymous event identity are retained. Mode-specific export is bounded to 250 records.

## v0.3 extension
Authenticated manual POST /api/v1/auditor/import accepts schema v1, validates counts, normalizes allowlisted check/status and computes local keyed report identity. Transaction inserts individual findings and report metadata; indexed live event/case store reused. Distinct reports do not auto-resolve prior findings. Findings are not alerts. Correlation uses indexed bounded nearest-neighbor query across timestamps only; no automatic case actions.

## AI Security manual adapter

Authenticated POST /api/v1/ai-security/import in live storage only. Strict benchmark-v1 schema, report identity HMAC with a separate installation key, complete allowlisted probe matrix, validated totals, normalized event rows and report metadata in one transaction. No raw model replies or prompts. Synthetic benchmark findings do not open alert cases. Declared live mode is not cryptographic source authentication. Import-only startup runs no pollers.
