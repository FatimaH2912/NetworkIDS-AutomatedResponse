# Test Cases (from the proposal)

**Safety rules for every test**
- Only attack the designated test systems, on the isolated lab network. Never any other machine, and never the university or home network.
- Agree the test IP addresses with the team first, and put the target addresses in `config.js` (`designatedTargets`).
- Keep attacks short and small (see the limits in each case).
- Make sure all VM clocks are synchronized (NTP), or correlation and latency numbers will be wrong.

**Logging each detection run** (cases 1 to 4, and 6), from the `member3-analytics-evaluation` folder:
```
node evaluation/testRuns.js start <case> <EXPECTED_TYPE or NORMAL> <attacker-ip> "short note"
   ... run the attack / traffic ...
node evaluation/testRuns.js end R001
node evaluation/testRuns.js finish R001      # needs the API running (npm start) and holding the alerts
node evaluation/testRuns.js report           # metrics, latency, run-by-run table
```
Expected types: `PORT_SCAN`, `BRUTE_FORCE`, `HIGH_VOLUME`, `SUSPICIOUS`, `NORMAL`.
Repeat each attack 5 to 10 times with variations. One run is not evidence.

Fill the **Actual** and **Result** lines of each case below, and save evidence (screenshots, the pcap, the JSON of the incident).

---

## Test Case 1: Normal Network Traffic

| | |
|---|---|
| **Goal** | Check that normal traffic does not generate unnecessary alerts. |
| **Metric** | False positives, false-positive rate (FPR), true negatives. |
| **Setup** | Attacker and target VMs on the lab network; normal use only. |
| **Steps** | 1. Capture 15 to 30 minutes of normal activity first (this also helps set thresholds): web browsing, ping, a few successful SSH logins (one typo is fine). 2. Log runs with expected `NORMAL`, several separate windows (e.g. 5 x 5 minutes). 3. Check the incident list. |
| **Expected** | No consistent high-severity incidents. Any incident counts as a false positive. |
| **Pass criteria** | No incident at High or Critical; FPR reported with the number of windows. |
| **Actual** | [fill in] |
| **Result** | [pass / fail] |
| **Evidence** | [screenshot of the incident list, the capture file name] |

## Test Case 2: Port Scan

| | |
|---|---|
| **Goal** | Detect a controlled port scan and raise a scored incident. |
| **Metric** | TP/FN, classification correctness, score band, detection latency. |
| **Steps** | Log a run with `PORT_SCAN`, then from the attacker VM, against ONE designated target: `nmap -sS <target>` (fast, default ports), then variations: `nmap -sS -p 1-1000 <target>`, `nmap -sT -p 1-200 <target>`, and a slow scan (e.g. `nmap -T2 -p 1-30 <target>`). Wait for the incident, then `finish` the run. |
| **Expected** | "Port Scan" incident; source IP and target identified; risk score generated; incident created; dashboard alert displayed. |
| **Pass criteria** | Correct type for the standard scans; score and band recorded; incident visible on the dashboard. Missed slow scans are recorded as false negatives and discussed (threshold: 10 ports). |
| **Actual** | [fill in] |
| **Result** | [pass / fail] |
| **Evidence** | [incident JSON, dashboard screenshot, pcap] |

## Test Case 3: Brute-Force Behavior

| | |
|---|---|
| **Goal** | Detect repeated authentication attempts and record the attempt count. |
| **Metric** | TP/FN, attempts recorded vs. actual, score, latency. |
| **Steps** | Log a run with `BRUTE_FORCE`, then against ONE designated target's SSH: `hydra -l testuser -P small_wordlist.txt -t 4 ssh://<target>` with a short wordlist (e.g. 10, 50 and 200 passwords, as separate runs). Compare the count in the incident (`summary.attempts`) with the wordlist size. |
| **Expected** | "Brute Force" incident; attempt count recorded; risk calculated; incident generated. |
| **Pass criteria** | Correct type; attempt count within a reasonable margin of the real number (explain any difference); score increases with more attempts. |
| **Actual** | [fill in] |
| **Result** | [pass / fail] |
| **Evidence** | [incident JSON, `/var/log/auth.log` excerpt, Wazuh alerts] |

## Test Case 4: High-Volume Traffic

| | |
|---|---|
| **Goal** | Detect a controlled burst of high-volume traffic and record the rate. |
| **Metric** | TP/FN, traffic rate recorded, severity, latency. |
| **Steps** | Log a run with `HIGH_VOLUME`, then, short and limited, against ONE designated target: e.g. `hping3 -S -p 80 -i u1000 -c 30000 <target>` (about 1,000 packets/s for about 30 s), and a lighter and a heavier rate as separate runs. Threshold in `config.js` is 500 packets/s. |
| **Expected** | "High-Volume Activity" incident; traffic rate recorded; severity calculated; alert generated. |
| **Pass criteria** | Correct type above the threshold; recorded rate close to the real rate; score reflects the volume. |
| **Actual** | [fill in] |
| **Result** | [pass / fail] |
| **Evidence** | [incident JSON with `summary.packetsPerSec`, capture statistics] |

## Test Case 5: Incident Investigation

| | |
|---|---|
| **Goal** | An analyst can open an alert from the dashboard and see full incident information and an evidence reference. |
| **Type** | Functional (pass/fail checklist, no metrics). |
| **Steps** | Generate an incident (e.g. from case 2 or 3). Open it from the dashboard. Tick each item below. |
| **Expected** | All items visible. |

Checklist:
- [ ] Incident id, attack type, risk score and band
- [ ] Source IP and targeted systems/ports
- [ ] Sources involved (network / Wazuh) and whether correlated
- [ ] First seen / last seen
- [ ] "Why this score" (factor breakdown)
- [ ] Evidence reference: the list of raw alerts (`alert_ids` / `evidence`)
- [ ] Status can be changed (open, investigating, resolved, false positive)

| **Actual** | [fill in] |
|---|---|
| **Result** | [pass / fail] |
| **Evidence** | [screenshots] |

## Test Case 6: Automated Response

| | |
|---|---|
| **Goal** | A high-risk incident triggers a critical alert, a controlled temporary block, and an audit log entry. |
| **Type** | Functional + timing. |
| **Steps** | Generate a high-risk incident on designated systems only (with the current weights a score of 75 or more needs e.g. a heavy flood against 3 designated systems, or a strong correlated attack; check the score first). Verify each step of the chain. Then test the safety rules (see below). |
| **Expected** | Detection → Risk Assessment → Critical Alert → Controlled Blocklist Action → Audit Log. |

Checklist:
- [ ] Incident created with score at or above 75 (Critical)
- [ ] Audit entry `CRITICAL_ALERT`
- [ ] Blocklist entry with status `requested` and an expiry time (temporary)
- [ ] Wazuh Active Response executes the block on the test machine (status becomes `active`; the attacker can no longer connect)
- [ ] Audit entry `BLOCK_REQUESTED`
- [ ] The block expires or can be removed
- [ ] **Safety:** a block is NOT created when a target is not a designated test system (audit shows `BLOCK_SKIPPED`)
- [ ] **Safety:** addresses in `neverBlock` are never blocked
- [ ] Time from detection to block recorded: [seconds]

| **Actual** | [fill in] |
|---|---|
| **Result** | [pass / fail] |
| **Evidence** | [GET /audit and GET /blocklist output, screenshots] |

## Test Case 7: Authentication and Authorization

| | |
|---|---|
| **Goal** | Users can only access functionality permitted by their role. |
| **Type** | Functional (owned by Members 4 and 5; you help run and record it). |
| **Steps** | Log in as each role and attempt each action. Record whether it was allowed. [Confirm the real role names with Members 4 and 5.] |

| Action | Admin | Analyst | Viewer | Not logged in |
|---|---|---|---|---|
| View incident list | expected: allowed | expected: allowed | expected: allowed | expected: denied |
| Open incident details/evidence | | | | |
| Change incident status | | | | |
| Request / remove a block | | | | |
| Manage users | | | | |
| View audit log | | | | |

Fill in "expected" for every cell first (from the proposal), then record "actual" and mark any mismatch.

| **Actual** | [fill in] |
|---|---|
| **Result** | [pass / fail] |
| **Evidence** | [screenshots of denied/allowed actions] |

---

## After all runs

1. `node evaluation/testRuns.js report` for the overall metrics and latency.
2. `node evaluation/replayModes.js` for network-only vs Wazuh-only vs hybrid on the same recorded alerts.
3. Tune thresholds once (`config.js`), re-run, and keep before/after tables.
4. Copy the numbers into the report (section 7 and 8 of `REPORT_DRAFT.md`).
