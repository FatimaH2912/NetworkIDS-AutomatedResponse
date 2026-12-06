# Member 2: Wazuh Platform and Automated Response

Hybrid Network IDS and Automated Incident Response System, CS-353 Information Security.
Everything you run is **Node.js** (no npm packages needed). The only non-JavaScript files are the configuration
files that Wazuh itself requires in XML, plus one small rsyslog config. Every file starts with a comment block
explaining what it does and how to run it.

## What this part does
Wazuh watches the **test machines** (SSH logins, firewall activity, file changes). Our custom rules detect the four
attack types. A Node.js ingestion service turns Wazuh alerts into the project's shared alert format. Wazuh Active
Response temporarily blocks the attacker, and a blocklist record tracks what happened to every attacker IP.

    attacker VM ---> victim VM (Wazuh agent) ---> Wazuh server (decoders + rules)
                          ^                              |
                          | block (active response)      v
                          +-------- ids-block-ip.js   wazuhIngest.js --> output/wazuh_alerts.jsonl (Members 3 and 4)
                                                             |
                                                       blocklistManager.js (status + history record)

## Folders and files
| Folder | File | What it is |
|---|---|---|
| wazuh-setup/ | installWazuhServer.js | Installs the Wazuh server (manager + indexer + dashboard) |
| wazuh-setup/ | deployCustomRules.js | Loads our decoders, rules and response settings into the server and restarts it |
| agents/ | installAgent.js | Installs and enrols the Wazuh agent on a test VM |
| agents/ | deployAgentComponents.js | Sets up firewall logging, the response script and agent log settings on a test VM |
| agents/ | agent_ossec_snippet.xml | Agent settings: which logs to send (Wazuh XML) |
| agents/ | rsyslog_idsprobe.conf | Puts firewall probe lines in their own log file |
| decoders/ | ids_project_decoders.xml | Teaches Wazuh to read the firewall probe lines |
| rules/ | ids_project_rules.xml | The 4 detection rules: port scan, brute force, DoS-like, suspicious |
| active-response/ | ids-block-ip.js | Script that blocks / unblocks an attacker IP on the test VM |
| active-response/ | manager_ossec_snippet.xml | Server settings: when to run the block script and for how long |
| ingestion/ | wazuhIngest.js | Converts Wazuh alerts to the shared alert format |
| blocklist/ | blocklistManager.js | Blocklist and status/history tracking, manual block/unblock |
| blocklist/ | config.js | All blocklist settings (test networks, protected IPs, block time, Wazuh API) |
| output/simulated/ | (generated) | Ready-made DUMMY results: alerts, responses, blocklist, raw logs, summary.txt |
| tests/ | member2.test.js | 9 automatic tests (no VMs needed) |
| tests/ | simulateAttacks.js | **No VMs needed:** simulates all attacks with dummy data through the real code |
| tests/ | attackSimulations.js | Generates the real controlled test attacks (needs the VMs) |
| tests/ | sample_wazuh_alerts.json | Six sample Wazuh alerts used by the tests |

## Step-by-step: put your part together

### A. On your own computer (no VMs): check the code works
1. Install Node.js 18 or newer from nodejs.org.
2. In this folder run `npm test` (or `node --test`). Expected: **pass 9, fail 0**.
3. Run `npm run demo`. Expected: 3 `ALERT` lines and 2 `RESPONSE` lines, and files appear in `output/demo/`.

### A2. VMs not working? Simulate everything with dummy data (no VMs at all)
`npm run simulate` generates dummy firewall and SSH logs for six scenarios (normal traffic, port scan, brute force,
DoS-like flood, suspicious connections, and a scan from an outside address), detects them with the real thresholds
from `rules/ids_project_rules.xml`, runs the real block-script logic against a pretend firewall, and sends everything
through the real ingestion and blocklist code. Results go to `output/simulated/` (open `summary.txt` first).
- To give Members 3 and 4 the files in the normal place: `node tests/simulateAttacks.js --out-dir output`
- Everything is marked `"simulated": true` in the alert evidence. In the report, say clearly that this is a simulation,
  not a live Wazuh detection. When the VMs work, repeat the real steps below and use the real output instead.

### B. Create three VMs (VirtualBox, Ubuntu Server 22.04)
4. `wazuh-server` (2 CPU, 4+ GB RAM, 50 GB), `victim-01` (1 CPU, 1 GB, 15 GB), `attacker` (1 CPU, 1 GB, 15 GB).
5. Give every VM two network adapters: Adapter 1 = NAT, Adapter 2 = Host-only. Tick "Install OpenSSH server" in the installer.
6. Run `ip a` on each VM and write down its 192.168.56.x address.

### C. Put this folder and Node.js on `wazuh-server` and `victim-01`
7. On both VMs:
       curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
       sudo apt-get install -y nodejs git
       sudo git clone <your-group-repo-url> /opt/ids-project
       cd /opt/ids-project/member2-wazuh-response

### D. Wazuh server
8. `sudo node wazuh-setup/installWazuhServer.js` (10-20 minutes). Save the admin password it prints.
9. `sudo node wazuh-setup/deployCustomRules.js`. It must end with "Done".
10. Open `https://<server-ip>` in your browser and log in as `admin`.

### E. Victim VM
11. `sudo MANAGER_IP=<server-ip> AGENT_NAME=victim-01 node agents/installAgent.js`
12. `sudo node agents/deployAgentComponents.js`
13. In the dashboard, Agents: `victim-01` must be **Active**. Note its agent ID; if it is not 001, edit `default_agent_ids` in `blocklist/config.js`.

### F. Start the ingestion (on `wazuh-server`, leave it running)
14. `sudo node ingestion/wazuhIngest.js --follow --input /var/ossec/logs/alerts/alerts.json`

### G. Attack from the attacker VM and verify
15. `sudo apt-get install -y nodejs git nmap hydra hping3` and copy `tests/attackSimulations.js` over (or clone the repo).
16. `TARGET=<victim-ip> node tests/attackSimulations.js portscan`, then `bruteforce` (first run `sudo adduser testuser` on the victim), `dos` (with sudo) and `suspicious`.
17. Verify:
    - the ingestion window prints `ALERT ... port_scan from <attacker-ip>`;
    - `cat output/wazuh_alerts.jsonl` shows the alerts in the shared format;
    - `node blocklist/blocklistManager.js list` shows the attacker IP and status;
    - `ping <victim-ip>` from the attacker fails until the 10-minute block ends;
    - `sudo tail /var/ossec/logs/active-responses.log` on the victim shows BLOCKED / UNBLOCKED lines.

### H. Hand over
18. Give Member 3 `output/wazuh_alerts.jsonl`, and Member 4 `output/wazuh_responses.jsonl` and `blocklist/blocklist.json`.
19. Agree with Members 1 and 3 on the attack names: `port_scan`, `brute_force`, `high_volume`, `suspicious_activity`.
20. Take dashboard screenshots and write your report section in `docs/report-sections/member2.md`.

## If something goes wrong
- `deployCustomRules.js` fails the configuration check: read the message; send it to the group/assistant. The rules use `not_same_field` / `same_field`.
- Agent not Active: check `ping <server-ip>` from the victim and that ports 1514 and 1515 are reachable.
- No port scan alerts: on the victim run `sudo tail -f /var/log/idsprobe.log` during a scan. If empty, re-run `sudo node agents/deployAgentComponents.js`.
- Block alert text differs from the samples: compare one real block alert in `/var/ossec/logs/alerts/alerts.json` with `tests/sample_wazuh_alerts.json` and adjust `convertResponse()` in `ingestion/wazuhIngest.js`.

## Safety
All attacks and responses stay on your own isolated test VMs. The block script only blocks private lab addresses and
never blocks the Wazuh server or localhost.

## Fatima Haroon 577112