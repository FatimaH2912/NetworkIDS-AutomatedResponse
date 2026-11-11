# Member 2: Wazuh Platform and Automated Response

## Your folders
- wazuh-setup/      Install and configuration notes and scripts (manager, indexer, dashboard)
- agents/           Agent enrollment steps and configs for the test VMs
- decoders/         Custom Wazuh decoders
- rules/            Custom Wazuh rules for port scan, brute force, DoS-like, suspicious activity
- ingestion/        Service converting Wazuh alerts (alerts file or API) into shared/contracts/detection-alert.json (source = "wazuh")
- active-response/  Wazuh Active Response scripts for the blocklist action
- blocklist/        Temporary blocklist logic, suspicious-source marking, response status tracking
- output/           Generated Wazuh alerts in the shared format
- tests/            Tests against the test VMs

## Safety
Responses apply only to designated test systems.
