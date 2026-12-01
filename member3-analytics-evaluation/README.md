# Member 3 Project: Analytics Core and Evaluation

Takes alerts from the network side (Member 1) and Wazuh (Member 2), classifies them, merges duplicates and
related alerts into incidents, scores risk 0 to 100, requests controlled blocks, and measures how well it all works.

## Run it (install Node.js LTS from nodejs.org first)

All commands run from inside the `member3-analytics-evaluation` folder (`cd member3-analytics-evaluation`).

```
node --test                      # 37 tests, no install needed
node evaluation/runEvaluation.js       # demo on MOCK data: scores, metrics, 3-way comparison
node risk-scoring/sensitivity.js         # change one factor at a time; writes data/sensitivity.csv

npm install                      # needed only for the API (Express + Supabase client)
npm start                        # API on http://localhost:3000 (memory storage unless Supabase is set)
```

Try the API (in a second terminal; needs Node 18+ for fetch):
```
curl -X POST http://localhost:3000/alerts -H "Content-Type: application/json" -d @mock-input/sample.json
curl http://localhost:3000/incidents
```

## What each file does

| File | Purpose |
|---|---|
| `config.js` | Every threshold, weight, cap, block rule and the designated test systems. |
| `mock-input/schema.js` | Shared alert format + validator (agree on it with Members 1 and 2). |
| `mock-input/converters.js` | Raw Wazuh / network alert -> shared format. **Based on assumed formats, check against real samples.** |
| `classification/classifier.js` | Summarizes alerts per IP, decides the attack type. |
| `risk-scoring/scoring.js` | Risk score 0-100, bands. |
| `correlation/correlator.js` | Removes duplicates, merges network + Wazuh alerts into incidents. |
| `output/handlers.js` | Ingestion pipeline and the controlled-response chain (Test 6). |
| `output/store.memory.js` / `output/store.supabase.js` | Where data is kept: memory (tests/demo) or Supabase (real). |
| `mock-input/mockAlerts.js` | Made-up alerts and labelled scenarios. |
| `output/server.js`, `output/supabase_schema.sql` | Express API and database tables (for Member 4). |
| `evaluation/metrics.js` | Accuracy, precision, recall, FPR, FNR, latency. |
| `evaluation/testRuns.js` | Logs REAL test runs (start time, expected type) and reports metrics. |
| `evaluation/replayModes.js` | Real three-way comparison: network-only vs Wazuh-only vs hybrid. |
| `risk-scoring/sensitivity.js` | Sensitivity analysis for the report. |
| `test-cases/TEST_CASES.md` | The 7 test case write-ups with steps, pass/fail criteria and a results table to fill in. |
| `test-cases/results_template.csv` | Empty results table (one row per run). |
| `HANDOFF.md` | Messages/specs for Members 1, 2, 4 and 5. |
| `REPORT_DRAFT.md` | Report skeleton; methodology written, results left as TODO. |

## What is tested and what is NOT

- Tested here (37 passing tests): classifier, scoring, correlation, dedup, converters (on an assumed Wazuh layout),
  ingestion, response safety rules, run logger, replay, metrics.
- NOT tested (needs packages or real systems): `output/server.js` (Express), `store.supabase.js` (live Supabase),
  anything involving real Wireshark/Wazuh data. Expect small fixes when you first run them.

## What only you and your team can do

- [ ] Get real sample alerts from Members 1 and 2 and fix `converters.js` / `schema.js` if they differ
- [ ] Put the real test VM addresses in `designatedTargets` (config.js)
- [ ] Run the 7 test cases on the real test systems, several times each, logging them with `testRuns.js`
- [ ] Tune thresholds and weights on real data (capture normal traffic first); keep before/after results
- [ ] Run `replayModes.js` for the real three-way comparison
- [ ] Fill the TODOs in `REPORT_DRAFT.md` with real results, in your own words

## Calibration notes (found while testing, worth discussing with your team)

1. With the starting weights, a single-target attack tops out around 70. A heavy flood against ONE system scores 70
   (High); against 2 systems 74; against 3 systems 77 (Critical). Brute force or scans against one system rarely reach 75.
   That is because "systems" and "ports" are structurally small for single-target attacks.
   Decide as a team: lower `blockThreshold`, raise the weight of attack type/volume, or keep it
   (and explain why in the report).
2. The score changes little between a light and a heavy flood (68 vs 70) because log scaling and caps saturate early.
   Check `node risk-scoring/sensitivity.js` and adjust caps (`config.js`) if you want more separation.
3. Mock numbers (e.g. hybrid beating either single side) are built into the made-up data. They show the code works,
   not that the hybrid approach is better. Only real runs prove that.
