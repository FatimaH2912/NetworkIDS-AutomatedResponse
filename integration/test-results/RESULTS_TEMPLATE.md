# Test results (fill in after running; keep the evidence screenshots in this folder)

Data used: [ ] simulated  [ ] real VMs.   Date: ________   Run by: ________

| # | Test case | How to run | Expected | Actual | Pass? | Evidence |
|---|---|---|---|---|---|---|
| 1 | Normal traffic raises no alert | Browse normally for 2 min, then check alerts | No incident | | | |
| 2 | Port scan detected | `nmap` from attacker VM (or `npm run simulate`) | Rule 100110 + network port-scan alert, PORT_SCAN incident | | | |
| 3 | SSH brute force detected | `hydra` (or simulate) | Rule 100120, BRUTE_FORCE incident | | | |
| 4 | High-volume traffic detected | `hping3` (or simulate) | Rule 100130, DOS incident | | | |
| 5 | Hybrid beats single source | `runEndToEnd.js`; compare incidents by "Detected by" | Hybrid incident has a higher score and is found even when one sensor misses it | | | |
| 6 | Automated response + audit log | Critical incident (score >= 81) | Block requested, Wazuh block reported, audit entries (CRITICAL_ALERT, BLOCK_REQUESTED, BLOCK_ACTIVE) | | | |
| 7 | Role-based access control | Sign in as viewer; try to block | HTTP 403, `ACCESS_DENIED` in audit log | | | |

Automatic results of the latest run: see `latest_run.md` (created by `runEndToEnd.js`).
