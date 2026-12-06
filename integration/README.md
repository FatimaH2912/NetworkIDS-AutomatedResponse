# Integration: connecting Members 1 to 5

Runs the full workflow **Monitor > Detect > Correlate > Classify > Prioritize > Respond > Record** end to end.
Node.js 20+, no npm packages. This folder only *connects* the other folders; it changes nothing inside them.

```
 Member 1  rules/runDetectors.js ──► network_alerts.jsonl ─┐
                                                           ├─► Member 3 analytics (convert, dedupe, correlate,
 Member 2  ingestion/wazuhIngest.js ► wazuh_alerts.jsonl  ─┘    classify, risk score)      [real code, in memory]
           └──────────────────────► wazuh_responses.jsonl ──┐                │
                                                            │   scripts/lib/adapter.js  (format translation)
                                                            ▼                ▼
                                          Member 4 backend  POST /api/ingest/{incidents, wazuh/agents,
                                          (auto response, audit)             wazuh/active-responses, traffic}
                                                            │
                                                            ▼
                                          Member 5 dashboard (VITE_DATA_MODE=api)
```

## Files
| File | What it is |
|---|---|
| `scripts/pipeline.js` | **Main program.** Reads the alert files, runs Member 3's code, sends the result to the backend. `--follow` keeps watching. |
| `scripts/lib/adapter.js` | The format translation (see table below). Pure functions, fully tested. |
| `scripts/runDemo.js` | One command, no VMs: simulates Members 1 and 2, starts the backend, runs the pipeline, verifies. |
| `scripts/verify.js` | Signs in like the dashboard and checks incidents, types, hybrid sources, false positives. Writes `test-results/verification.json`. |
| `scripts/lib/synthTraffic.js` | Dummy packet tables for the demo (same layout as TShark's CSV). |
| `scripts/lib/io.js`, `http.js` | Small helpers. |
| `tests/adapter.test.js`, `tests/pipeline.test.js` | 16 tests. The pipeline test uses a fake backend, so no server is needed. |
| `demo/sample_backend_incident.json` | Example of exactly what the backend receives (a hybrid brute force). |
| `test-results/` | Output of the last demo run (payloads, `last_run.json`, `verification.json`). |
| `.env.example` | Settings (backend address, ingest key, file locations). Copy to `.env`. |

## A. Check it works (no VMs)
```
cd integration
npm test                       # expected: pass 16, fail 0
node scripts/runDemo.js        # expected: "18/18 checks passed" and "DEMO COMPLETE"
node scripts/runDemo.js --dry-run     # same without a backend; payloads are written to test-results/
node scripts/runDemo.js --block-at 50 # lowers the auto-block score so you can see the block chain fire (see "Findings")
node scripts/runDemo.js --keep        # leave the backend running, then start the dashboard (command is printed)
```
The first demo run installs the backend packages (`npm install` in `member4-backend`).
The demo data is **simulated** (alerts carry `"simulated": true`). Say so in the report; do not present it as a live detection.

## B. Real run (on the test VMs)
1. **Backend** (any machine): `cd member4-backend && cp .env.example .env`, set `INGEST_API_KEY` and `ALLOWED_RESPONSE_CIDRS=192.168.56.0/24`, then `npm start`.
2. **Member 2** (Wazuh server): `sudo node ingestion/wazuhIngest.js --follow --input /var/ossec/logs/alerts/alerts.json`
3. **Member 1**: `node rules/runDetectors.js --input pcaps/<file>.pcap --evidence` (writes `output/network_alerts.jsonl`; run again after each new capture).
4. **Integration**: `cp .env.example .env`, set `API_URL` and `INGEST_API_KEY`, then `node scripts/pipeline.js --follow`.
   Use `--csv member1-network-detection/output/csv/<file>.csv` once per capture to also fill the dashboard's traffic chart.
5. **Dashboard**: `cd member5-dashboard && VITE_DATA_MODE=api npm run dev`.
6. **Check**: `node scripts/verify.js` (needs a mock-mode backend or `VERIFY_EMAIL` / `VERIFY_PASSWORD` for a real account).

Running `pipeline.js` again is safe: the backend merges an attack by `correlation_key` and ignores repeated alert ids.

## What the adapter translates (differences found by reading the code)
| Problem | Resolution |
|---|---|
| Member 3 calls floods `HIGH_VOLUME`; the backend uses `DOS` | mapped in `TYPE_MAP` |
| Member 3 incidents lack `schema_version`, `correlation_key`, `detection_rule`, `recommended_response`, `evidence[]` | built from the incident and its alerts; key = `ip|type|start second`, stable per attack |
| Member 3 alert fields `src_ip`, `dst_ips`, `dst_ports` vs backend `source_ip`, `destination_ip`, `destination_port` | renamed per alert; non-IP targets (e.g. an agent name) are dropped instead of failing the incident |
| Member 1 numbers alerts `NET-0001...` from scratch on every run, but the backend treats `alert_id` as unique | content hash appended (`NET-0001-ab12cd34`), same alert always gets the same id |
| Member 2 reports `status: "completed"`; backend wants `EXECUTED|FAILED|PENDING` | mapped; agents are registered first so responses link to a named agent |
| `shared/contracts/incident.json` (`"Port Scan"`, `"Critical"`, `incident_id`) differs from what the backend accepts | the **backend format wins** here, because it is what is built and tested; update the contract file (needs group agreement) |
| Member 3's own block request (`handlers.js`) would double up with the backend's automatic block | pipeline sets `blockThreshold: Infinity` for Member 3, so **the backend is the single place that decides to block** |

## Findings you should discuss as a group (from the demo run, not guesses)
1. **No incident reaches the block score of 81.** Hybrid incidents scored 36 (suspicious), 43 (brute force), 51 (port scan), 60 (flood); a Wazuh-only incident scored 14. This is the calibration issue already noted in `member3-analytics-evaluation/HANDOFF.md`. So the backend never blocks automatically with the current weights. The blocks in the demo come from Wazuh's own Active Response (Member 2). Decide: lower the threshold, or raise the weights in `member3-analytics-evaluation/config.js` after tuning on real captures. `--block-at 50` shows the rest of the chain working: the backend blocks the source, marks the incident Contained, and Member 2's "block completed" report then confirms that record (HTTP 200 instead of 201 for a matched block).
2. **Two components can block the same IP.** Wazuh Active Response (rule level) and the backend's automatic response (score level). Agree who owns which case and put it in the report.
3. **Unblock events are not forwarded.** The backend has no machine-to-machine unblock route; blocks expire there by their own timer (`DEFAULT_BLOCK_MINUTES`, 60) while Wazuh's last 10 minutes (`default_ttl_seconds`). Member 4 could add `POST /api/ingest/wazuh/active-responses` handling for an `UNBLOCKED` status.
4. **Traffic totals are added, not replaced.** The backend sums into hourly buckets, so send each capture's `--csv` once.
5. **Wazuh-only scores are low** because each Wazuh alert is one event with no packet counts. That is the expected benefit of the hybrid approach, but it is also the reason real three-way numbers must come from `member3-analytics-evaluation/evaluation/replayModes.js` on real runs.
6. Member 3's `designatedTargets` in `config.js` is not used by the integration (the backend's `ALLOWED_RESPONSE_CIDRS` is the active safety rule). Keep both pointing at the lab.

## Troubleshooting
- `Cannot reach the backend`: start it (`npm start` in `member4-backend`) or check `API_URL`; the default port is 4000.
- `HTTP 401` on ingest: `INGEST_API_KEY` here must equal the one in `member4-backend/.env`.
- `HTTP 400` with `errors`: the line shows the field the backend rejected; the full body is in `test-results/payload_incidents.json`.
- `0 network alerts`: Member 1's file is empty or in another folder; pass `--network <file>`.
