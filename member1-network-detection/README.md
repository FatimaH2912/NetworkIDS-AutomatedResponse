# Member 1: Traffic Analysis and Network Detection

## Your folders
- capture/      TShark capture scripts and Wireshark configuration notes
- pcaps/        Sample PCAPs: normal, port-scan, brute-force, high-volume (controlled test traffic only)
- extraction/   Scripts that turn PCAPs into network events (shared/contracts/network-event.json)
- rules/        Detectors: port scan, brute force, high-volume/DoS-like, suspicious connections
- config/       Thresholds and time windows for each rule
- output/       Generated network detection alerts (shared/contracts/detection-alert.json, source = "network")
- tests/        Rule tests using the sample PCAPs

## Also deliver
A short document listing which network rules overlap with Wazuh rules (for Member 3).
