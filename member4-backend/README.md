# Member 4: Backend Platform

Express API for the Hybrid Network IDS. It handles:

- **Sign-in and roles:** Administrator, Security Analyst and Viewer.
- **Incidents and their lifecycle.**
- **Automated response:** blocking and marking suspicious sources.
- **Audit logging.**
- **Ingest:** receives scored incidents (Member 3), traffic totals (Member 1) and Wazuh data (Member 2).

It serves exactly what `member5-dashboard` calls.

## Run it

Node.js 20 or newer.

```sh
cd member4-backend
npm install
npm start          # API on http://localhost:4000/api, mock mode (in-memory demo data)
npm test           # 59 tests
```

With no Supabase keys it runs in **mock mode**: seeded demo data held in memory, reset on restart.
Demo accounts are `admin@ids.lab`, `analyst@ids.lab` and `viewer@ids.lab`, all with password
`LabDemo#2026` (mock mode only).

To use it with the dashboard, run the dashboard in API mode from another terminal. Its `/api` requests
are proxied to port 4000:

```sh
cd member5-dashboard
VITE_DATA_MODE=api npm run dev     # http://localhost:5173
```

Send a sample attack with the backend running:

```sh
npm run demo:ingest -- hybrid      # or port_scan | brute_force | dos | suspicious
```

`hybrid` is a brute force reported by both the network sensor and the target's Wazuh agent.

Send Member 3's analytics output (incidents in Member 3's own format):

```sh
npm run demo:analytics                     # real Member 3 output on Members 1 and 2's sample alerts
npm run demo:analytics -- incidents.json   # or a file Member 3's code wrote
```

## Folders

| Folder | What's in it |
|---|---|
| `src/routes/` | Every HTTP route: authenticate, then check the permission, then call a service |
| `src/middleware/` | Sign-in tokens, the permission check (denials are audited), and the `X-Ingest-Key` check |
| `src/services/` | Business logic: incident lifecycle, correlation, automated response, audit, statistics, Wazuh views (`services.js`); validation; roles and permissions (`rbac.js`); Wazuh ingest (`wazuhIngest.js`); sign-in for mock mode and Supabase (`auth/`) |
| `src/config/` | Environment settings (`index.js`) and the Supabase data store (`supabaseStore.js`) |
| `database/` | `migrations/` (001 schema, 002 Wazuh, 003 invite-only accounts) and `seed.sql`; `npm run db:setup` applies them |
| `mock-data/` | Demo dataset standing in for Members 1–3 (`seed.js`) and the in-memory store |
| `scripts/` | `db:setup`, `admin:create` and `supabase:check` (real accounts, see below), `demo:ingest` and `demo:analytics` (send sample incidents), `seed:supabase` (demo data into Supabase) |
| `tests/` | API, permission, Member 3 analytics ingest (`analytics-ingest.test.js`, on Member 3's real output in `tests/fixtures/`), lifecycle, automated response, Wazuh and password-reset tests, plus two checks against the dashboard: every call it makes has a route here (`dashboard-contract.test.js`), and the shared logic matches its copy (`shared-sync.test.js`) |
| `api/` + `vercel.json` | Runs the API as a Vercel Function |

### Shared with the dashboard

The dashboard's demo mode runs the same business logic in the browser, in `member5-dashboard/shared/`.
These files must stay identical to the dashboard's copies, and `tests/shared-sync.test.js` fails if they drift apart:

- `src/services/`: `constants.js`, `rbac.js`, `validate.js`, `net.js`, `services.js`
- `mock-data/`: `seed.js`, `memoryStore.js`

When you change one, copy it to the other folder.

## API

Signed-in calls send `Authorization: Bearer <token>`. Errors return `{ "error", "errors": [{ "field", "message" }] }`.
The dashboard routes and their responses are listed in `member5-dashboard/README.md`. These are the Wazuh ones:

| Route | Who | Returns |
|---|---|---|
| `GET /api/wazuh/overview` | Admin, Analyst | `{ summary, agents, by_level, top_rules, active_responses }` |
| `GET /api/wazuh/alerts?min_level=&agent_id=&linked=&search=&page=&limit=` | Admin, Analyst | `{ items, total, page, limit, pages }` |

Incidents carry `sources`: `["network"]`, `["wazuh"]` or `["network", "wazuh"]`.
`GET /api/incidents` filters with `detection=NETWORK|WAZUH|HYBRID`.

### Ingest (machine to machine, header `X-Ingest-Key`)

| Route | From | Body |
|---|---|---|
| `POST /api/ingest/analytics-incidents` | Member 3 | **Member 3's incidents exactly as her code produces them**, so nothing needs converting. Send what `ingestAlerts()` returns, a list of incidents, or one incident (with `evidence` from `GET /incidents/:id` if you have it). Details below. |
| `POST /api/ingest/incidents` | Member 3 | A scored incident (format below). Its `alerts` may come from `"network"` or `"wazuh"`. Returns 201 when the incident is new, or 200 when it was merged into an open incident with the same `correlation_key`. |
| `POST /api/ingest/traffic` | Member 1 | `{ "buckets": [{ "bucket": "<ISO hour>", "packets", "bytes", "flows" }] }` |
| `GET /api/ingest/rules` | Members 1–2 | Enabled detection rules with their thresholds |
| `POST /api/ingest/wazuh/agents` | Member 2 | `{ "agents": [{ "agent_id": "001", "name", "status": "ACTIVE", "ip", "os", "version", "group", "last_keepalive" }] }`. Updates agents by `agent_id`; fields left out keep their stored values. |
| `POST /api/ingest/wazuh/alerts` | Member 2 | `{ "alerts": [{ "alert_id", "detected_at", "rule_id", "rule_name", "wazuh_level": 0-15, "agent_id", "source_ip", "groups", "full_log" }] }`, for host alerts that are not part of an attack. Re-sending an `alert_id` is ignored. |
| `POST /api/ingest/wazuh/active-responses` | Member 2 | `{ "agent_id", "srcip", "status": "EXECUTED"\|"FAILED"\|"PENDING", "command", "message", "timeout_sec" }`. This is the result of a block on a host. |

**Member 3's format** (`POST /api/ingest/analytics-incidents`): `src_ip`, `attack_type`, `risk_score`, `sources`,
`first_seen`, `alert_ids`, `summary`, `factors`, and optionally `evidence`. The backend translates each one:

- `HIGH_VOLUME` becomes `DOS`. Each `incident_id` becomes the correlation key, so re-sending an incident updates it instead of duplicating it.
- With `evidence`, every alert keeps its rule, Wazuh level, agent and log line, plus the PCAP file name.
- Without `evidence`, alert ids starting `NET-` count as network alerts and ids starting `WAZ-` as Wazuh alerts.
- `NORMAL` incidents are skipped.
- A score of 61 or more goes through the automated response policy below.
- The reply lists each incident as created, merged, skipped or rejected (with the reason). One bad incident never stops the rest.

**A scored incident** (the backend's own format):

```json
{
  "schema_version": "1.0",
  "correlation_key": "192.168.56.105|BRUTE_FORCE|2949712",
  "detected_at": "2026-11-29T13:05:12Z",
  "attack_type": "BRUTE_FORCE",
  "risk_score": 88,
  "detection_rule": "NET_BRUTE_FORCE",
  "source_ip": "192.168.56.105",
  "destination_ip": "192.168.56.20",
  "destination_port": 22,
  "recommended_response": "BLOCK_IP",
  "alerts": [
    { "alert_id": "net-7f3a91", "source": "network", "detected_at": "2026-11-29T13:05:12Z", "attack_type": "BRUTE_FORCE", "source_ip": "192.168.56.105" },
    { "alert_id": "1764421512.4242", "source": "wazuh", "wazuh_level": 10, "agent_id": "001", "agent_name": "ubuntu-target-01",
      "detected_at": "2026-11-29T13:05:20Z", "attack_type": "BRUTE_FORCE", "source_ip": "192.168.56.105", "full_log": "sshd[4242]: Failed password for invalid user admin" }
  ],
  "evidence": [{ "type": "PCAP", "reference": "pcaps/incident_0042.pcap", "sha256": "<64 hex>" }]
}
```

- `attack_type`: `PORT_SCAN`, `BRUTE_FORCE`, `DOS` or `SUSPICIOUS`.
- Severity comes from `risk_score`: 0–30 Low, 31–60 Medium, 61–80 High, 81–100 Critical. A `severity` sent with the incident is ignored.

**This differs from `shared/contracts/incident.json`.** That file uses forms like `"Port Scan"`, `"Critical"` and `incident_id`.
The group needs to agree on one format before Member 3 connects.

## Automated response

| Risk score | What happens automatically |
|---|---|
| 81 and up (Critical) | The source is blocked for `DEFAULT_BLOCK_MINUTES`, and the incident moves to Contained. |
| 61–80 (High) | The source is marked suspicious. |
| Below 61, or `recommended_response: "NONE"` | Nothing. An analyst decides. |

Both actions only touch addresses inside `ALLOWED_RESPONSE_CIDRS` (default `192.168.56.0/24`).
Anything outside that range is refused and written to the audit log as DENIED.

**This differs from the group's examples, which use `192.168.1.x`.** Set `ALLOWED_RESPONSE_CIDRS` to the real test network.

When a source is blocked, the backend records a Wazuh Active Response (`firewall-drop`) on the attacked host's agent.
When Member 2's responder reports the outcome to `/api/ingest/wazuh/active-responses`, that record is updated with the real result.

## Real accounts (Supabase)

Mock mode signs in with the demo accounts. Real people sign in through Supabase Auth, and only
people an administrator has added can get in.

### Set up a Supabase project (once)

1. **Create the project:** at supabase.com, create a project for the group and choose a strong
   database password.
2. **Fill in `.env`:** copy `.env.example` to `.env` and fill in:
   - `SUPABASE_URL`, `SUPABASE_ANON_KEY` and `SUPABASE_SERVICE_ROLE_KEY`, from Project Settings → API.
   - `DATABASE_URL`, from Project Settings → Database → Connection string → **Session pooler**,
     with your database password in it.
   - Remove `DATA_MODE=mock`.

   The service-role key and `DATABASE_URL` are secrets. `.env` is never committed.
3. **Turn off public sign-ups:** in Supabase, go to Authentication → Sign In / Providers and turn
   off **"Allow new users to sign up"**. Invites still work.
4. **Allow the reset page:** in Authentication → URL Configuration, add
   `http://localhost:5173/reset-password` under **Redirect URLs**, plus the deployed dashboard's
   `/reset-password` later.
5. **Run the setup commands:**

```sh
npm run db:setup                                              # creates the tables (safe to re-run)
npm run admin:create -- --email you@example.com --name "Your Name"   # prints a link to set your password
npm run supabase:check                                        # reports anything still missing
npm start
```

Open the link `admin:create` printed, choose your password, and sign in on the dashboard. Then
add everyone else from **Users and roles**.

### Adding people

On **Users and roles**, an administrator enters a name, email and role, then clicks **Add and invite**.

- **The invite link:** the dashboard shows a one-time link to send to the person, for example on
  WhatsApp. It opens a page where they choose their own password (at least 10 characters).
- **Nobody else knows the password,** and nobody types one in for them.
- **Expired or lost link:** **New invite link** makes a fresh one.
- **Emailing invites instead:** set `INVITE_BY_EMAIL=true` to have Supabase email the invite.
  Supabase's built-in email only reaches members of your Supabase team, and only a few emails
  an hour. For anyone else, add an email provider under Authentication → SMTP Settings first.

### What keeps strangers out

- **No automatic accounts:** migration `003_invite_only.sql` removes the database trigger that
  gave every new Supabase account a profile. The backend only writes a profile when an
  administrator adds someone.
- **Sign-ups without a profile get nothing:** an account created any other way has no profile,
  so the backend refuses its sign-in, and row-level security gives it no role.
- **Sign-ups switched off too:** the backend warns at startup if they're still on, and so does
  `npm run supabase:check`.
- **Role checks on every request:** roles are read from the database each time, so a role change
  applies straight away. A Viewer never receives IP addresses or evidence.
- **Lockouts:** after 5 failed sign-ins for one account (or 20 from one IP address) in 15
  minutes, sign-in is locked.
- **Resets:** password resets use one-time email links, and a reset signs the person out everywhere.

### The database protects itself as well

- Row-level security is on for every table, and only the backend's service-role key can write.
- The audit log is append-only.
- Severity must match the risk score.
- An IP can be on the blocklist only once at a time.
- Wazuh levels are limited to 0–15.

### Optional

- **Demo data:** `npm run seed:supabase` loads the demo incidents into the database.
- **Verified database certificate:** `npm run db:setup` connects with TLS. Set `DATABASE_CA_CERT`
  to the certificate from Project Settings → Database → SSL to also verify the server.

## Deploy (Vercel)

1. **New project:** import the repo with **Root Directory** `member4-backend`. `vercel.json` runs the API at `/api`.
2. **Environment variables:**
   - Connect the Supabase database (Storage tab) so the Supabase keys are added.
   - `INGEST_API_KEY`: a long random value. Give it to Members 1–3.
   - `CORS_ORIGINS`: the dashboard's address.
3. **Point the dashboard at it:** in the dashboard's Vercel project, set `VITE_DATA_MODE=api` and
   `VITE_API_URL=https://<backend>.vercel.app/api`.

All settings are listed in `.env.example`.
