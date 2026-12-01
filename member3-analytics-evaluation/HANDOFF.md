# Handoff Notes (from Member 3)

Copy the part for each member into a message.

---

## For Member 4 (backend)

**What you get:** the folders `classification/`, `correlation/`, `risk-scoring/`, `mock-input/`, `output/` and the shared `config.js`, `output/server.js` (example Express routes), and `output/supabase_schema.sql`.
It is plain Node.js (CommonJS). If your backend uses ES modules or TypeScript, tell me and I will convert it.

**How it works:** the main function is `ingestAlerts(store, rawAlerts, { format })` in `output/handlers.js`.
It converts, validates, saves alerts, rebuilds incidents for each affected source IP, saves them, and requests a
controlled block when the risk score is high. `output/server.js` only wraps this in routes, so you can mount the same
routes in the team's main Express app.

**Routes (already written in output/server.js):**

| Route | Purpose |
|---|---|
| `POST /alerts?format=shared\|wazuh\|network` | Send one alert or a list. Replies with accepted count, rejected alerts (with reasons) and the incidents touched. |
| `GET /alerts` | All stored alerts (used by `evaluation/replayModes.js`). |
| `GET /incidents` | Incidents, highest risk first. |
| `GET /incidents/:id` | One incident plus its evidence (the raw alerts). Used for Test 5. |
| `PATCH /incidents/:id/status` | Body `{ "status": "investigating" }`. Allowed: open, investigating, resolved, false_positive. |
| `GET /blocklist`, `GET /audit` | Response records for Test 6. |

**Please do:**
1. Create the tables with `supabase_schema.sql` (or tell me your names and I will adjust `store.supabase.js`).
2. Set `SUPABASE_URL` and `SUPABASE_SERVICE_KEY` (server only, never in the React app). Without them the server keeps data in memory.
3. Add real login and roles (Test 7). The only protection in my file is an optional `API_KEY` header.
4. Make sure the VM clocks use NTP: correlation and latency numbers depend on timestamps.

**Agree with Member 2:** blocks happen at `blockThreshold` (75, "Critical"). My code writes a `blocklist` row with
status `requested`; Wazuh Active Response should carry it out and change the status to `active`.
Blocks are only requested if every targeted system is in `designatedTargets` in `config.js`
(replace the example addresses with the real test VMs).

---

## For Member 5 (frontend / dashboard)

Each incident returned by `GET /incidents`:

```json
{
  "incident_id": "INC-10.0.0.60-1795356000000",
  "src_ip": "10.0.0.60",
  "attack_type": "BRUTE_FORCE",
  "also_matched": [],
  "risk_score": 70,
  "risk_band": "High",
  "sources": ["network", "wazuh"],
  "correlated": true,
  "first_seen": "2026-11-22T14:00:00.000Z",
  "last_seen": "2026-11-22T14:00:05.000Z",
  "alert_ids": ["alert-00002", "alert-00001"],
  "summary": { "ports": [22], "targets": ["10.0.0.11"], "attempts": 200, "bytes": 180000,
               "packets": 2400, "eventsPerMin": 184.6, "confidence": 0.9 },
  "factors": { "type": 0.7, "attempts": 0.77, "systems": 0.25, "ports": 0.01, "volume": 0.75, "frequency": 1 },
  "bonus": 10,
  "status": "open",
  "created_at": "...", "updated_at": "..."
}
```

| Field | Show it as |
|---|---|
| `attack_type` | Label: PORT_SCAN, BRUTE_FORCE, HIGH_VOLUME, SUSPICIOUS |
| `risk_score`, `risk_band` | 0-100 meter. Low 0-24, Medium 25-49, High 50-74, Critical 75-100 |
| `sources`, `correlated` | Badge such as "Network + Wazuh (correlated)" |
| `summary` | Attempts, ports, targets, traffic and rate |
| `factors` | Small bar chart "why this score" (each value is 0 to 1) |
| `status` | Dropdown that calls `PATCH /incidents/:id/status` |
| `GET /incidents/:id` | Adds `evidence`: the raw alerts. This is the "evidence reference" for Test 5. |

Also useful: `GET /blocklist` and `GET /audit` for the response panel (Test 6).

---

## For Member 1 (network side): please send me

1. 10 real sample alerts and one small pcap.
2. Which fields each alert has. The shared format is in `mock-input/schema.js`; if yours differs, I will update the aliases in `mock-input/converters.js`.
3. How `detection_confidence` (0 to 1) is calculated.
4. Whether you send one alert per attack or many repeated ones, and the timestamp time zone.
5. A reference to evidence (pcap file or path) for each alert, if possible, for Test 5.

## For Member 2 (Wazuh side): please send me

1. 10 real `alerts.json` entries, and the same alerts after your conversion.
2. Which Wazuh rule IDs map to which attack type, and how you set `failed_auths` and the `suspicious` hint.
3. If your ingestion service already outputs the shared format, I will use it as is (`format=shared`). If not, tell me and I use `format=wazuh` (`mock-input/converters.js`).
4. The Active Response script's status updates (requested to active to expired) so the blocklist stays accurate.
5. The designated test system addresses.
