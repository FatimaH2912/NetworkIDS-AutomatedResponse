# Integration: connecting Members 1–5

This folder holds the glue that joins the five parts into one working system, plus the demo script and the test-results
template. Everything is **Node.js 18+ with no npm packages**, and every script is commented.

```
Member 1  network sensor  -> member1.../output/network_alerts.jsonl ─┐
Member 2  Wazuh           -> member2.../output/wazuh_alerts.jsonl   ─┤ feedAnalytics.js
                             member2.../output/wazuh_responses.jsonl ┘        │  POST :3000/alerts, /responses
Member 3  analytics (:3000)  classify, correlate, score, request block        │
                                         │ bridgeToBackend.js  (translates formats)
Member 4  backend (:4000/api)  database, login + roles, auto-response, audit log
                                         │ same API
Member 5  dashboard (:5173)  VITE_DATA_MODE=api
```

| File | Purpose |
|---|---|
| `scripts/common.js` | Paths, addresses (`ANALYTICS_URL`, `BACKEND_URL`, `INGEST_KEY`), file and HTTP helpers |
| `scripts/makeDemoData.js` | Dummy network alerts lined up with Member 2's simulated Wazuh alerts (hybrid, network-only, Wazuh-only cases) |
| `scripts/checkContracts.js` | Checks Member 1 and 2 output against `shared/contracts/detection-alert.json` |
| `scripts/feedAnalytics.js` | Sends alerts and Wazuh block reports to Member 3 |
| `scripts/bridgeToBackend.js` | Converts Member 3 incidents to Member 4's format and posts them (also Wazuh agents and active responses) |
| `scripts/verifyBackend.js` | Asks the backend whether the chain worked (test cases 2–7) |
| `scripts/runEndToEnd.js` | Runs all of the above in order and saves `test-results/latest_run.md` |
| `scripts/selfCheck.js` | Tests the chain with no installs, using stand-ins that run Member 3's and Member 4's real logic |
| `demo/DEMO_SCRIPT.md` | What to type and say in the live demo |
| `test-results/RESULTS_TEMPLATE.md` | Table for the report's testing chapter |

## Important: why a simulated attack may not appear in the dashboard

`cd member2-wazuh-response && npm run simulate` only creates simulated alert/log files. It does **not** send those files to the backend by itself.

For the API-connected dashboard (`member5-dashboard/.env` has `VITE_DATA_MODE=api`), run the complete integration pipeline from the repository root:

```bash
node integration/scripts/runEndToEnd.js --simulate --demo-data --start-servers --keep-running
```

Keep that terminal open. In a second terminal, start the dashboard:

```bash
cd member5-dashboard
npm install
npm run dev
```

Open `http://localhost:5173`, sign in as `analyst@ids.lab` / `LabDemo#2026`, then open **Incidents** or **Overview**. Those pages now refresh every five seconds, so incidents created by the pipeline should appear without manually reloading the browser.

If you already started Member 3 and Member 4 in separate terminals, run the pipeline without `--start-servers`:

```bash
node integration/scripts/runEndToEnd.js --simulate --demo-data
```

The dashboard's top-bar **Simulate detection** control is intentionally available only in browser Demo mode. It is not the real multi-member integration simulator. In API mode, use the integration command above.

## Step by step

**0. One-time setup** (needs internet; each member's folder has its own README)
```
cd member3-analytics-evaluation && npm install
cd ../member4-backend && npm install && copy .env.example .env      (macOS/Linux: cp)
cd ../member5-dashboard && npm install
```

**1. Quick check, no servers needed**
```
cd member2-wazuh-response && npm run simulate
cd .. && node integration/scripts/selfCheck.js
```
It must end with `Self-check passed`. If not, a data format has drifted; read the FAIL line.

**2. Full run against the real servers (three terminals, from the repository root)**

Terminal 1: `cd member3-analytics-evaluation && npm start`  (port 3000)
Terminal 2: `cd member4-backend && npm start`  (port 4000, mock mode, `INGEST_API_KEY` = `dev-ingest-key`)
Terminal 3: `node integration/scripts/runEndToEnd.js --simulate --demo-data`

Or let it start the servers for you: `node integration/scripts/runEndToEnd.js --simulate --demo-data --start-servers --keep-running`

**3. See it in the dashboard**
```
cd member5-dashboard
set VITE_DATA_MODE=api          (macOS/Linux: export VITE_DATA_MODE=api, or edit .env)
npm run dev
```
Open http://localhost:5173 and sign in as `analyst@ids.lab` / `LabDemo#2026`.

**4. With real data instead of simulated** (VMs working): run Member 1 (`npm run detect`) and Member 2's ingestion, then
`node integration/scripts/runEndToEnd.js --real`.

## What you should see (simulated demo)

| Source IP | Attack | Seen by | Expected outcome |
|---|---|---|---|
| 192.168.56.32 | DoS flood | network + Wazuh | score ≥ 81, block requested, backend auto-block, audit entry |
| 192.168.56.31 | SSH brute force | network + Wazuh | High score, marked suspicious |
| 192.168.56.30 | Port scan | network + Wazuh | Medium/High, no block |
| 192.168.56.40 | Brute force | network only | Low-Medium, single-source |
| 192.168.56.33 | Suspicious | Wazuh only | Low, single-source |
| 203.0.113.9 | Port scan | Wazuh only | detected, **never blocked** (outside the lab network) |

Exact scores depend on Member 3's weights (`config.js`); tuning them is Member 3's job.

## Things the group must agree on (found while joining the parts)

1. **Attack names.** Member 3 says `HIGH_VOLUME`, Member 4 says `DOS`. The bridge maps it. Pick one and say so in the report.
2. **Incident format.** `shared/contracts/incident.json` does not match what Member 4's backend accepts (its "scored incident" format, schema 1.0). The bridge follows Member 4. Update the contract file or tell the team why it differs.
3. **Status words.** Member 3 uses `open/investigating/...`, Member 4 uses `NEW/INVESTIGATING/CONTAINED/RESOLVED/FALSE_POSITIVE`. The bridge sends no status; the backend starts every incident at `NEW`.
4. **Which machines may be blocked.** Member 3: `designatedTargets` / `neverBlock` in `config.js`. Member 4: `ALLOWED_RESPONSE_CIDRS` in `.env` (default `192.168.56.0/24`). Both must list your real test VM addresses.
5. **Two places decide blocking.** Member 3 *requests* a block in its own blocklist; Member 4 auto-blocks in its database; Member 2's Wazuh Active Response does the real iptables block. In the report, describe which one is authoritative (recommended: Member 4 decides, Wazuh enforces).

## Honest limits

- `selfCheck.js` uses stand-ins for the servers. Only `runEndToEnd.js` proves the real Express servers work.
- The dummy data is simulated. Label it a simulation in the report.
- Member 3's evidence counts are read from alias names such as `connection_count`; Member 2's ingestion was adjusted to supply them.
- The end-to-end run was written to match the code in the repository, but I could not start the real Express servers where it was written. Run step 2 yourselves and fix anything it reports.
