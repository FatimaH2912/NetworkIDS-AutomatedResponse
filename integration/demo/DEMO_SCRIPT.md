# Live demo script (about 8 minutes)

State up front: "The attack traffic in this demo is **simulated** (no virtual machines), using the same thresholds
and the same block logic as the real setup."

**Before the demo:** three terminals open at the repository root; `npm install` done everywhere.

| Min | Who | Do / say | Command |
|---|---|---|---|
| 0:00 | Member 4 | Start backend, show health | `cd member4-backend && npm start` |
| 0:30 | Member 3 | Start analytics | `cd member3-analytics-evaluation && npm start` |
| 1:00 | Member 2 | Show Wazuh rules loaded and a port scan firing in logtest | `docker exec -it MGR /var/ossec/bin/wazuh-logtest` (paste 15 lines, rule 100110) |
| 2:30 | Member 2 | Generate simulated attacks | `cd member2-wazuh-response && npm run simulate` |
| 3:00 | Member 1 | Show network alerts (dummy data) | `node integration/scripts/makeDemoData.js` then open `integration/demo/demo_network_alerts.jsonl` |
| 3:30 | Member 3 | Run the pipeline: alerts in, incidents, scores, block request | `node integration/scripts/runEndToEnd.js --simulate --demo-data` |
| 5:00 | Member 5 | Dashboard in API mode: incidents list, hybrid vs single-source, Wazuh page | http://localhost:5173 as analyst |
| 6:30 | Member 4 | Audit log and blocklist; sign in as viewer and show the block button refused (RBAC) | Dashboard > Audit, Blocklist |
| 7:30 | Everyone | Show `integration/test-results/latest_run.md` | |

**If something fails live:** run `node integration/scripts/selfCheck.js` (needs no servers) and explain what it shows.
