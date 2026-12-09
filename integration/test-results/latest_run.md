# Latest end-to-end run

Run: 2026-12-09T18:03:43Z  |  Data: simulated data (no VMs)

| Check | Result | Detail |
|---|---|---|
| Backend returns incidents created from the pipeline | PASS | 55 incidents from 192.168.56.30-40 |
| Port scan, brute force and DoS incidents all present | PASS | BRUTE_FORCE, SUSPICIOUS, DOS, PORT_SCAN |
| At least one HYBRID incident (network + wazuh) | PASS | 192.168.56.40:network, 192.168.56.40:network, 192.168.56.40:network, 192.168.56.33:wazuh, 192.168.56.33:wazuh, 192.168.56.33:wazuh, 192.168.56.32:network+wazuh, 192.168.56.32:network+wazuh, 192.168.56.32:network+wazuh, 192.168.56.31:network+wazuh, 192.168.56.31:network+wazuh, 192.168.56.31:network+wazuh, 192.168.56.30:network+wazuh, 192.168.56.30:network+wazuh, 192.168.56.30:network+wazuh, 192.168.56.40:network, 192.168.56.40:network, 192.168.56.40:network, 192.168.56.40:network, 192.168.56.40:network, 192.168.56.40:network, 192.168.56.40:network, 192.168.56.40:network, 192.168.56.33:wazuh, 192.168.56.33:wazuh, 192.168.56.33:wazuh, 192.168.56.33:wazuh, 192.168.56.33:wazuh, 192.168.56.33:wazuh, 192.168.56.33:wazuh, 192.168.56.33:wazuh, 192.168.56.32:network+wazuh, 192.168.56.32:network+wazuh, 192.168.56.32:network+wazuh, 192.168.56.32:network+wazuh, 192.168.56.32:network+wazuh, 192.168.56.32:network+wazuh, 192.168.56.32:network+wazuh, 192.168.56.32:network+wazuh, 192.168.56.31:network+wazuh, 192.168.56.31:network+wazuh, 192.168.56.31:network+wazuh, 192.168.56.31:network+wazuh, 192.168.56.31:network+wazuh, 192.168.56.31:network+wazuh, 192.168.56.31:network+wazuh, 192.168.56.31:network+wazuh, 192.168.56.30:network+wazuh, 192.168.56.30:network+wazuh, 192.168.56.30:network+wazuh, 192.168.56.30:network+wazuh, 192.168.56.30:network+wazuh, 192.168.56.30:network+wazuh, 192.168.56.30:network+wazuh, 192.168.56.30:network+wazuh |
| At least one network-only and one wazuh-only incident | PASS |  |
| Blocklist contains a block for a pipeline incident | FAIL | 0 blocklist rows |
| Audit log recorded incident creation | PASS |  |
| Audit log recorded a successful block or a Wazuh active response | PASS | USER_LOGIN, WAZUH_ACTIVE_RESPONSE, INCIDENT_CREATED, ACCESS_DENIED, USER_LOGIN_FAILED |
| Viewer role is refused when blocking an IP (HTTP 403) | PASS | got HTTP 403 |
| Wazuh page has agent data from Member 2 | PASS | HTTP 200 |

8 passed, 1 failed.

Note: input data is SIMULATED (no VMs); say so in the report.
