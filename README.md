# JUN SOC v0.3.0 — Live Monitoring

Local, personal SOC research prototype. **Demo mode remains the default.** Live mode explicitly polls selected local source APIs with GET only. No external access, remote scans, active blocking, or automated source startup. It does not establish that an attack occurred.

## Quick start — macOS

Python 3.11+; no additional Python dependencies for JUN SOC itself. Extract the ZIP to Downloads. Stop v0.1.0 first with Ctrl+C (or use a different SOC port).

```bash
cd ~/Downloads/jun-soc-v0.3.0
python3 -m jun_soc
```

Open the exact URL printed by Terminal, normally http://127.0.0.1:8780/, and paste the random session token. Do not share or photograph the token.

## Live connection: start with Wi-Fi Lab

You must own or have explicit permission to monitor the network and local services. Do not use the Security Box synthetic Docker demo as a real source. JUN SOC does not independently authenticate upstream data or distinguish synthetic data supplied by an upstream service from actual measurements.

### Terminal 1: existing jun-wifi-lab

Open the **existing repository's directory** (the path below is an example), activate its already installed environment:

```bash
cd ~/Downloads/jun-wifi-lab
source .venv/bin/activate
python -m uvicorn jun_wifi_lab.web.app:app --host 127.0.0.1 --port 8782
```

Open http://127.0.0.1:8782/temporal and click START yourself. This is the source's opt-in monitor (30s). Confirm measurements in its own UI. Stop it in that UI or Terminal when finished. No sudo required for normal temporal monitor according to its README.

### Terminal 2: JUN SOC

```bash
cd ~/Downloads/jun-soc-v0.3.0
python3 -m jun_soc --live --wifi-port 8782
```

Open http://127.0.0.1:8780/ and enter the new token. Wait approximately 10–30 seconds for the next polling/measurement. The LIVE / SOURCE REPORTED label is shown. Sources shows the upstream status; the Wi-Fi history chart shows RSSI, noise, SNR actually reported by the source. If no signal values are received, it remains empty, not random.

Optional read-only API check (does not start monitoring):
```bash
curl -fsS http://127.0.0.1:8782/api/monitor/status
```

### Add Security Box, after independently confirming your signed configuration

Use only the **existing native monitor** with the independently verified trust configuration. Do not create or re-sign a baseline to bypass a verification problem, and do not enroll unknown devices just because they are observed. Do not use the synthetic demo. The source's own README explains installation and signed configuration.

Terminal A, from jun-security-box's activated environment and repository directory:
```bash
python harness.py
```

Terminal B in same repository (with its environment activated):
```bash
python -m uvicorn dashboard:app --host 127.0.0.1 --port 8781
```

Confirm its local dashboard and monitor status. Then stop JUN SOC and restart it with both explicit ports:
```bash
python3 -m jun_soc --live --wifi-port 8782 --security-box-port 8781
```

JUN SOC reads /monitor and /events; it does not call /devices, gather MAC addresses, modify trust, or start the original monitor. The ARP dashboard is unauthenticated; keep it strictly bound to loopback. A missing/stale heartbeat is not proof of an attack. The latest-50 alert endpoint cannot guarantee that all events are captured.

Use only one SOC process per data directory; do not run two processes on the same port or simultaneously with different source configurations. If your upstream port is different, specify its exact existing loopback port instead; ports must be distinct and cannot equal the SOC port. --poll-seconds 5–300 (default 10). Ctrl+C stops SOC polling only; stop source monitors separately.

## Data and privacy

- DEMO uses ~/.jun-soc/demo.sqlite3 (existing v0.1.0 data retained); LIVE uses ~/.jun-soc/live.sqlite3. The same directory contains separate databases; demo fixture writes are rejected in live mode. No mode-switch API. Never mix source test/demo data with a real research dataset; use a separate owner-only --data-dir when doing integration trials.
- Source identities are not authenticated; do not interpret LIVE as verified production telemetry. Only fixed upstream event types and validated numeric/enum evidence are retained. No upstream raw logs, SSID, BSSID, IP, MAC, interface, analysis or credentials are deliberately persisted. Review notes are manual, private and local; do not type sensitive details.
- Source state: active (fresh reported monitoring), stopped, stale, unknown, waiting, disabled, error. API availability and source monitoring status are separate. Last successful read and coverage are visible; failures do not imply no alerts.
- Each source returns a bounded window: Wi-Fi latest 120 samples + anomaly endpoint; separate GETs can race and unmatched anomalies are skipped, shown in coverage. ARP latest 50 events + latest heartbeat; complete backfill is not possible. No lost-event reconstruction. Source ID + upstream ID + timestamp + type deduplicate; changed evidence for same identity rejects batch. Source database resets, multiple source instances and timestamps may cause ambiguity. Do not mix distinct sensors in one data directory.
- The activity histogram is the last 24 UTC hours. The Wi-Fi trend shows up to 120 stored samples, and gaps over 45 seconds are disconnected. Summary counts are all-time; Wi-Fi quality alerts are NOT detections of an attack.
- Event API supports cursor pagination; case view shows only the top 250; export is bounded to latest 250. Source auto-polling continues while the browser is closed; the browser overview refreshes every 5s while unlocked. Event Explorer refresh is manual to preserve pagination.
- Cap: 100,000 events per DB. Disk quotas, retention/pruning, authenticated upstream identity, uninterrupted historical backfill and production deployment are not implemented. API error/status is surfaced if cap reached. All data is private file permissions, not encrypted.

## Security and verification

- Fix: initial page can be opened by normal cross-site top-level GET navigation (e.g. ChatGPT link). API access, subresource cross-site access, nonlocal Host and POST foreign Origin remain rejected.
- Standard library transport uses numeric 127.0.0.1, GET only, fixed endpoint paths, no redirects, no proxy, per-socket timeout, 512 KiB response cap. No arbitrary target URLs. No source writes. UI uses textContent for untrusted values.
- Tests: `python3 -m unittest discover -s tests -v`, `node --check jun_soc/static/app.js`.
- Optional browser smoke: `PYTHONPATH=. python3 tests/browser_smoke.py` (requires Playwright and a browser). See docs/TEST_REPORT.md.
- Source contracts inspected at GitHub commits: jun-security-box 33d8aa817b9f6893dd60707cfba9be3705cf12bd; jun-wifi-lab 5e7370b34bbdf1efb07d46213d35097251ce319a. Other versions may differ; incompatible data fails closed.
- The owner confirmed v0.2.0 Mac screenshots with Wi-Fi and Security Box active, and historical ARP alerts imported. v0.3.0 itself has not been tested on the Mac; tests use local mock sources and synthetic fixtures. Further testing required before relying on telemetry. Do not publish databases, tokens, source details or review notes.

## v0.3.0: Security Auditor and investigation

1. Stop all older JUN SOC processes that share the same data directory (Ctrl+C in each Terminal). Keep Wi-Fi Lab and Security Box running if authorized.
2. Start v0.3.0. This example keeps the ports already used in the Mac experiment:

```bash
cd ~/Downloads/jun-soc-v0.3.0
python3 -m jun_soc --port 8783 --live --wifi-port 8782 --security-box-port 8781
```

3. Open http://127.0.0.1:8783/ directly; enter the new token.
4. **Sources → Security Auditor → 診断レポートを取り込む**. Select a JSON report exported from the existing Security Auditor dashboard or its authorized CLI. No scan is launched, no source is sent externally. Schema v1 (standard, sast, dependency-online); at most 256 KiB / 1000 findings with a matching status summary. Report and finding timestamps, status, allowlisted check categories and installation-keyed pseudonyms are retained. Actual target identifiers, paths, URL, raw evidence, recommendations, extra report data, CVE details and package names are not retained. Unknown check IDs are coarsened to other. An imported report is not a live sensor; IMPORTED is independent of ACTIVE. The diagnosis total counts imported finding rows across historical reports, not unique unresolved vulnerabilities. Repeat imports are deduplicated including reordered findings. No inference of remediation from a subsequent report.
5. **Overview**: Wi-Fi window defaults to the last 15 minutes, with 1 hour or retained 120 samples selectable. Auto/fixed vertical scale; no interpolation across >45s gaps. If no data in that window, it says so. All graph axes remain in dBm/dB, no rescaling of raw values.
6. **Temporal correlation**: nearest Wi-Fi quality alert within ±5 minutes of each of latest 100 ARP alert anchors. Shows up to 20 candidate pairs. Association is only temporal, not proof of same hardware, causality, attack, or identity. Results are computed over available retained data, not complete coverage. No automatic case merge, escalation, closure or actions.
7. **Analyst Queue**: open cases first, then recent observations (within 15 minutes), then severity and observed time. Recent/historical filters are relative to the current summary clock, not ingestion time. Historical alerts imported now do not become current, and recent candidates are not proof of ongoing attacks. Queue cap 250 remains.

Existing v0.2.0 live.sqlite3 is reused; additions create the auditor metadata key, report table and index without modifying existing event records. Back up your private data directory while all SOC processes are stopped before updating. No destructive migration. If a separate experiment is preferred, use --data-dir with a fresh owner-only directory.

## AI Security report integration

Use a dedicated private data directory for an initial trial. No Wi-Fi/ARP service or running model is required to inspect a previously exported report:

```bash
python3 -m jun_soc --port 8783 --live --import-only --data-dir ~/.jun-soc-ai-trial
```

Open http://127.0.0.1:8783/ and enter the printed session token. Under **Sources → AI Security**, select a `benchmark-v1` JSON exported by jun-ai-security in live mode. The existing explicit source-port command also supports the import panel. `--import-only` does not start any collector and cannot be combined with source ports.

- Accepts up to 256 KiB, 1–3 allowlisted models, 1–3 rounds and basic/extended/research suites (at most 138 rows). Requires complete, unique probe slots and matching per-model and overall counts. Demo and calibration schemas are rejected.
- Saves only the allowed model/probe/round/variant/status, report configuration, timestamps and installation-keyed report identity. Raw report IDs, input prompts, responses, previews, evidence, guidance and free-form fields are not persisted. Nothing is sent to an external service or a model.
- AI findings appear under Event Explorer → AI Security → 診断. The source is IMPORTED, never ACTIVE. Findings (including DANGER) do not create incident cases; the verdict is based only on fixed synthetic benchmark tasks and does not prove an attack or the model's safety.
- Report history shows the latest 50 reports; repeated/reordered reports are deduplicated. A changed result or metadata under the same report ID is rejected atomically. A new report is not automatic remediation. Source provenance and the declared live mode are not authenticated; import only reports you trust.
- This adds a separate report table and local key to the live database. Existing records are retained; the demo database remains separate. Back up private data before updating.

## Roadmap

Future: durable source cursors, time/disk retention, further endpoint and AI security adapters, independently validated correlation and source authentication.
