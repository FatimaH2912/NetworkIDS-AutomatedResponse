# Hybrid Network IDS and Automated Incident Response System

Workflow: Monitor > Detect > Correlate > Classify > Prioritize > Investigate > Respond > Record

## Folder layout
- shared/                       Agreed JSON contracts and mock data (everyone reads, change only by agreement)
- member1-network-detection/    Wireshark/TShark capture, PCAP processing, network detection rules
- member2-wazuh-response/       Wazuh deployment, custom rules, alert ingestion, blocklist and Active Response
- member3-analytics-evaluation/ Classification, risk scoring, correlation, test cases, metrics
- member4-backend/              Express APIs, Supabase schema, Auth, RBAC, incidents, audit logging
- member5-dashboard/            React dashboard and Vercel deployment
- integration/                  End-to-end scripts and demo

## Rules
1. Work only inside your own member folder.
2. Do not edit shared/contracts without telling the group.
3. Build against mock data until the real component is ready.
4. Use your own Git branch (member1, member2, ...) and open pull requests into main.
5. Do not commit secrets. Keep keys in a local .env file (see .gitignore).
6. Test only on your designated test VMs and isolated networks.

## Team
1. Fatima Haroon
2. Noor Fatima
3. Ayesha Kashaf
4. Abdul Rehman Haider
5. Muhammad Rehan
