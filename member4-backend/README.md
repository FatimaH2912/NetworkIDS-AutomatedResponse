# Member 4: Backend Platform

## Your folders
- src/routes/       Express API routes (incidents, alerts, responses, users, audit logs, Wazuh data)
- src/middleware/   Auth and role-based access control (Administrator, Security Analyst, Viewer)
- src/services/     Incident lifecycle, evidence/PCAP references, audit logging
- src/config/       Supabase client and environment configuration
- database/         schema.sql and migrations (users, network events, incidents, responses, audit logs, Wazuh agent and alert metadata)
- mock-data/        Mock scored incidents standing in for Member 3
- tests/            API and RBAC tests

Incident statuses: New, Investigating, Contained, Resolved, False Positive.
