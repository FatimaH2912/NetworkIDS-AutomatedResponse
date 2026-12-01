# Report Draft: Analytics Core and Evaluation (Member 3)

> HOW TO USE THIS: sections 1 to 5 describe what the code does, so they are mostly ready.
> Read each one against the code, correct anything that no longer matches after tuning,
> and put it in your own words (you need to be able to explain every line in a viva).
> Sections 6 to 8 contain **[TODO]** markers: those numbers MUST come from your real test runs.
> Do not use the mock-data numbers from `runEvaluation.js` as results.

## 1. Role in the hybrid system

The analytics core turns raw alerts into prioritized incidents. It receives alerts from the network
analysis component (Member 1) and the Wazuh host-based component (Member 2) in a shared format,
classifies them into four attack types, merges related alerts into one incident, assigns a risk score
from 0 to 100, and passes the result to the incident store, the dashboard and the controlled response.
It also measures the system through the seven test cases.

## 2. Attack taxonomy

| Type | Definition | Main indicators | MITRE ATT&CK |
|---|---|---|---|
| Port Scan | One source probes many ports or hosts to find open services | Many distinct destination ports in a short time, small packets | T1046 Network Service Discovery |
| Brute Force | Repeated login attempts against a service to guess credentials | Many failed authentications, or many connections to a login port such as 22 | T1110 Brute Force |
| High-Volume (DoS) | Traffic at a rate meant to overwhelm a target | Very high packets per second to one target | T1498 Network Denial of Service |
| Suspicious Activity | Anomalous behaviour that fits none of the above | Invalid usernames or other events flagged as odd by a detector | n/a (catch-all) |

[TODO: add 1 or 2 references per attack type, e.g. the Nmap book and the ATT&CK pages. Verify the technique IDs on attack.mitre.org before citing.]

## 3. Classification methodology

**Input.** Alerts in the shared format (`mock-input/schema.js`): source (network or wazuh), source IP,
timestamp, targeted IPs and ports, event count, failed logins, bytes, packets, detection confidence.

**Incident grouping.** Alerts from the same source IP are sorted by time. A new incident starts when the gap
between two alerts exceeds 5 minutes (`windowMs`). Exact duplicate alerts are removed first.
Because grouping is by source IP and time only, a network alert and a Wazuh alert about the same IP merge
into one incident.

**Summary.** For each incident the totals are computed per sensor and the larger value is used, so that the same
50 login attempts reported by both sensors are counted once rather than twice. Distinct ports and targets are the
union across sensors; confidence is the maximum.

**Rules** (all thresholds are in `config.js`; starting values, tuned in section 7):

| Type | Rule |
|---|---|
| High-Volume | packets per second >= 500 |
| Brute Force | failed logins >= 5, or >= 10 connections to only login ports (21, 22, 23, 3389, 5900) |
| Port Scan | >= 10 distinct destination ports |
| Suspicious | a detector marked the activity as suspicious |
| Normal | none of the above (no incident is created) |

**Ambiguity.** If several rules match, the first in this order wins: High-Volume, Brute Force, Port Scan,
Suspicious. The other matches are kept in `also_matched` and give a multi-stage bonus in the score.

**Design choice to state:** thresholds are applied to a whole incident (alerts grouped with gaps under
5 minutes) rather than a strict sliding 60-second window.

[TODO: insert the classification flowchart.]

## 4. Risk scoring model

```
score = 100 x (0.25 type + 0.20 attempts + 0.15 systems + 0.10 ports + 0.15 volume + 0.15 frequency)
        x (0.5 + 0.5 x confidence) + bonuses, limited to 0..100
```

| Factor | Weight | Normalization | Why |
|---|---|---|---|
| Attack type | 0.25 | Lookup: scan 0.4, suspicious 0.5, brute force 0.7, high-volume 0.8 | Some attacks are inherently more harmful |
| Attempts | 0.20 | log10(1+x) / log10(1+1000), capped at 1 | Persistence matters, but the 10,000th attempt adds less than the 10th |
| Affected systems | 0.15 | targets / total test systems | Wider spread, higher impact |
| Targeted ports | 0.10 | ports / 100, capped | Breadth of probing |
| Traffic volume | 0.15 | log scale, cap 10 MB | Size of the activity |
| Frequency | 0.15 | events per minute / 120, capped | Speed gives less time to react |
| Confidence | multiplier | 0.5 + 0.5 x confidence | An unsure detection should score lower but not vanish |

**Bonuses:** +10 when both the network and Wazuh sensors report the source (two independent sources agree),
+5 when the source matched two or more attack types (multi-stage).

**Bands:** Low 0-24, Medium 25-49, High 50-74, Critical 75-100. A score of 75 or more requests a temporary block.

**Why a weighted sum:** simple, transparent and tunable, like the published CVSS scoring approach.
Its limits: weights are chosen by hand and the model is linear.

[TODO: replace the justification column with your own reasoning after tuning, and insert the sensitivity
charts made from `data/sensitivity.csv` (`npm run sensitivity`).]

## 5. Implementation and response

Pipeline: ingest, convert, validate, save, rebuild incidents for the affected IP, score, save, respond.
Technologies: Node.js with Express, Supabase PostgreSQL for storage. Modules: `schema`, `converters`,
`classifier`, `scoring`, `correlator`, `handlers`, stores (memory and Supabase), evaluation scripts.

**Controlled response (Test 6).** A score at or above the block threshold writes a CRITICAL_ALERT audit entry and
a blocklist entry with status "requested" and an expiry time (temporary block). Wazuh Active Response carries the
block out on the test machine. Safety rules: a block is requested only if every targeted system is a designated test
system, and never for addresses on the never-block list. Skipped blocks are logged as BLOCK_SKIPPED.

## 6. Test design

Seven test cases from the proposal. Ground truth for each run is logged with `evaluation/testRuns.js` (attack start time,
expected type); the result and detection latency are recorded from the API.

| # | Test case | Type | Measured |
|---|---|---|---|
| 1 | Normal traffic | Detection | false positives, FPR |
| 2 | Port scan | Detection | TP/FN, score, latency |
| 3 | Brute force | Detection | TP/FN, attempts recorded, score, latency |
| 4 | High-volume | Detection | TP/FN, rate recorded, score, latency |
| 5 | Incident investigation | Functional | pass/fail checklist |
| 6 | Automated response | Functional | pass/fail per step, time to block |
| 7 | Authentication and authorization | Functional | role-by-action pass/fail table |

Definitions: TP = attack run classified with the correct type; FN = missed or wrong type; FP = normal run that produced an
incident; TN = normal run with no incident. Accuracy, precision, recall, FPR, FNR as in `evaluation/metrics.js`.
Detection latency = incident creation time minus attack start time.

[TODO: describe the environment (VMs, addresses, tools and commands used), number of repetitions per case,
and how normal traffic was generated and for how long.]

## 7. Results

[TODO: table per test case (runs, correct, mean score, mean latency): `node evaluation/testRuns.js report`]
[TODO: overall metrics table and confusion matrix]
[TODO: tuning: what you changed, before and after metrics]
[TODO: pass/fail tables for tests 5, 6 and 7 (with the team)]

## 8. Network-only vs Wazuh-only vs Hybrid

[TODO: table from `node evaluation/replayModes.js` (same recorded alerts replayed in each mode).]
[TODO: discuss which attack types each side detects well or badly, and the value of correlation (higher scores,
fewer misses). Report what the data shows, even if it differs from what you expected.]

## 9. Limitations and future work

- Weights, thresholds and the correlation bonus are chosen by hand and tuned on a small lab data set.
- Controlled lab traffic is not real-world traffic; results may not generalize.
- Attacks from many source IPs (distributed) are not grouped together, because grouping is by source IP.
- Attacks that are slow and low-volume can stay below the thresholds (false negatives).
- Scores depend on accurate timestamps across machines.
- Possible future work: learn weights from labelled data, group by target or campaign, adaptive thresholds from a traffic baseline.
- [TODO: add anything you observed in testing, e.g. how single-target attacks scored (see README, "Calibration notes").]
