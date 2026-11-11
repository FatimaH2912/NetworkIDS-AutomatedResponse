# Member 3: Analytics Core and Evaluation

## Your folders
- classification/   Attack classification (Port Scan, Brute Force, DoS/High-Volume, Suspicious Activity)
- risk-scoring/     Risk formula on a 0-100 scale (Low 0-30, Medium 31-60, High 61-80, Critical 81-100)
- correlation/      Merge network and Wazuh alerts for the same source IP; deduplicate overlaps
- test-cases/       The seven test cases from the proposal, with scripts and expected results
- evaluation/       Metrics: accuracy, precision, recall, FP/FN rate, latency; network-only vs Wazuh-only vs hybrid
- mock-input/       Mock alerts standing in for Members 1 and 2
- output/           Scored incidents (shared/contracts/incident.json)
- tests/            Unit tests
