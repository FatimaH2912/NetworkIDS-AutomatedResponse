# Member 5: Dashboard and Deployment

React security dashboard (Vite) for the Hybrid Network IDS. It runs on its own with demo data,
or against Member 4's backend (`member4-backend`) with one setting.

## Run it

Node.js 20 or newer.

```sh
cd member5-dashboard
npm install
npm run dev        # http://localhost:5173, demo mode (no backend needed)
npm run build      # static files in dist/ (what Vercel serves)
npm test           # 17 tests: Wazuh views, detection sources, permissions, pages
```

With the backend, run it first (`cd member4-backend && npm start`, port 4000), then:

```sh
VITE_DATA_MODE=api npm run dev     # /api is proxied to the backend on port 4000
```

Demo accounts: `admin@ids.lab`, `analyst@ids.lab`, `viewer@ids.lab`, all with
password `LabDemo#2026` (set in `shared/seed.js`). They work in demo mode and against the backend
in its mock mode. The sign-in page lists them in demo mode.

## Real accounts

In API mode with the backend in Supabase mode, people sign in with real accounts. An administrator
adds each person on **Users and roles** (name, email, role), and the dashboard shows an invite link
to send them. The link opens the password page (`/reset-password`), where they choose their own
password. Setup steps are in `member4-backend/README.md` ("Real accounts").

## Data modes

Set in `.env` (copy `.env.example`):

| `VITE_DATA_MODE` | What the dashboard talks to |
|---|---|
| `demo` (default) | `src/mock-api/`: the same business logic as the API, running in the browser on seeded data. Resets on reload. Admins and analysts get a **Simulate detection** button. |
| `api` | Member 4's backend at `VITE_API_URL`, or `/api` on the same site when that is not set. In `npm run dev`, `/api` is proxied to `http://localhost:4000` (override with `API_PROXY`). |

Only `VITE_` variables reach the browser, and everything in them is public. Never put a key or
secret in one: those belong in the backend's `.env`.

## Folders

| Folder | What's in it |
|---|---|
| `src/pages/` | Overview, Incidents, Incident investigation, Attack analytics, Wazuh, Response (blocklist and watchlist), Reports, Detection rules, Users and roles, Audit log, Sign in, Reset password |
| `src/components/` | Layout and navigation, command bar (⌘K), shared UI pieces, sign-in scene |
| `src/charts/` | Reusable charts: attacks over time, most targeted ports (Recharts), and share-of-total breakdowns |
| `src/services/client.js` | The one API client. Every backend call is listed in it. |
| `src/mock-api/demo.js` | Demo backend used when `VITE_DATA_MODE=demo` |
| `src/lib/` | Session and sign-in state, formatting helpers |
| `shared/` | Roles and permissions (`rbac.js`), statuses and attack types (`constants.js`), incident lifecycle and response policy (`services.js`), demo seed data. Used by demo mode, so the dashboard behaves the same as the real API. |
| `tests/` | Vitest tests: `shared.test.js` (business logic) and `ui.test.jsx` (pages rendered against the demo backend) |

Pages are shown or hidden by role using `shared/rbac.js`. That is only for display: the backend
must enforce the same permissions on every route.

## The API it calls

`member4-backend` serves all of these. Its test `tests/dashboard-contract.test.js` reads
`src/services/client.js` and fails if any call here has no backend route.

All paths are under `/api`. JSON in and out. Signed-in calls send `Authorization: Bearer <access_token>`.
Errors return `{ "error": "message", "errors": [{ "field", "message" }] }` (the second part only
for validation errors). A 401 signs the user out; a 403 shows "no permission".

| Call | Used for | Returns |
|---|---|---|
| `POST /auth/login` `{ email, password }` | Sign in | `{ session: { access_token, refresh_token, expires_at }, user }` |
| `POST /auth/refresh` `{ refresh_token }` | Renew an expired session | same as login |
| `POST /auth/logout` | Sign out | 204 |
| `GET /auth/me` | Current user | `{ user: { id, name, email, role, permissions: [] } }` |
| `POST /auth/forgot` `{ email }` | Password reset email | same answer whether or not the account exists |
| `POST /auth/reset` `{ access_token, password }` | Set new password from the email link | |
| `GET /stats/overview` | Overview page | `{ totals, by_type, by_status, traffic_trend, recent }` |
| `GET /stats/analytics?days=` | Attack analytics | `{ days, total, by_type, by_severity, by_status, over_time, top_sources, top_ports }` |
| `GET /incidents?status=&severity=&attack_type=&from=&to=&search=&page=&limit=` | Incident list | `{ items, total, page, limit, pages }` |
| `GET /incidents/:id` | Investigation page | `{ incident, alerts, evidence, timeline, responses, source_block, allowed_transitions }` (viewers get `{ incident }` only, with no IPs, rule or evidence) |
| `GET /incidents/:id/evidence` | PCAP references and hashes | array |
| `PATCH /incidents/:id/status` `{ status, note }` | Move through the lifecycle | updated incident; 409 for a transition that isn't allowed |
| `GET /blocklist`, `GET /watchlist`, `GET /responses` | Response page | arrays |
| `POST /responses/block` `{ ip, duration_minutes, reason, incident_id }` | Manual block | 201 |
| `POST /responses/unblock/:id` | Remove a block early | |
| `POST /responses/mark-suspicious` `{ ip, reason, incident_id }` | Add to watchlist | 201 |
| `GET /reports/summary?from=&to=` | Reports page | `{ generated_at, generated_by, from, to, summary, incidents, responses }` |
| `GET /rules`, `PATCH /rules/:id` | Detection rules page (thresholds) | |
| `GET /users`, `POST /users`, `PATCH /users/:id/role` `{ role }` | Users and roles | |
| `GET /audit-logs?action=&result=&page=&limit=` | Audit log | `{ items, total, page, limit, pages }` |
| `GET /wazuh/overview` | Wazuh page | `{ summary, agents, by_level, top_rules, active_responses }` |
| `GET /wazuh/alerts?min_level=&agent_id=&linked=&search=&page=&limit=` | Wazuh alert feed | `{ items, total, page, limit, pages }` |

The incidents list also takes `detection=NETWORK|WAZUH|HYBRID`, and every incident carries
`sources`: `["network"]`, `["wazuh"]` or `["network", "wazuh"]`.

Values the dashboard expects:

- Roles: `ADMIN`, `ANALYST`, `VIEWER`
- Statuses: `NEW`, `INVESTIGATING`, `CONTAINED`, `RESOLVED`, `FALSE_POSITIVE`
- Attack types: `PORT_SCAN`, `BRUTE_FORCE`, `DOS`, `SUSPICIOUS`
- Severity: `LOW` (0–30), `MEDIUM` (31–60), `HIGH` (61–80), `CRITICAL` (81–100), from the risk score
- Alert source: `network` or `wazuh`. Wazuh levels run 0–15.

These differ from some of the examples in `shared/contracts/` (for example `"Port Scan"` there).
The group should agree on one form; changing it on the dashboard side is a small edit in
`shared/constants.js`.

The exact shapes are easiest to see in `shared/services.js`, which demo mode runs: a backend that
returns what it returns will work with the dashboard unchanged.

## Wazuh (with Member 2)

The **Wazuh** page (analysts and administrators) shows:

- **Agents:** one per test host, with state (active or disconnected), last check-in and alerts in the last 24 hours.
- **Alert feed:** every Wazuh alert with its rule level (0–15), rule, agent, source IP and raw log line. You can filter by level, agent, or whether it's part of an incident.
- **Top rules:** which Wazuh rules fired most in the last 7 days.
- **Active responses:** the `firewall-drop` commands Wazuh ran on the attacked host when the system blocked a source, and whether each one worked.

Elsewhere, every incident shows which detector reported it: the network sensor, Wazuh, or both.
The Incidents page filters by this. Attack analytics has a **Detected by** breakdown (network only,
Wazuh only, both), which is the comparison Member 3's evaluation needs.

What this needs from the others:

- **Member 2:** Wazuh alerts sent to the backend as detection alerts with `source: "wazuh"`, plus
  `wazuh_level`, `agent_id`, `agent_name`, `groups` and `full_log`. Agent status and active
  response results also go to the backend. The demo uses Wazuh's built-in sshd and Windows logon
  rules (5760, 5763, 60122, 60204), and placeholder ids 100110–100410 for Member 2's custom rules.
- **Member 4:** done in `member4-backend`. It has the two `/wazuh` routes, `sources` on incidents,
  the `detection` filter, and ingest endpoints for Member 2's agents, alerts and Active Response results.

## Testing against the backend

The tests here use the in-browser demo backend. The backend's own tests check the other side:
every call in `src/services/client.js` has a route (`dashboard-contract.test.js`), and its copy of
the shared logic matches `shared/` (`shared-sync.test.js`). The two have also been run together,
with every page checked for each role.

## Deploy to Vercel

Import the repo on Vercel with **Root Directory** `member5-dashboard`. `vercel.json` here sets
the Vite build and sends every page path to `index.html`, so links work on reload. Set `VITE_DATA_MODE=api` and
`VITE_API_URL=https://<backend>.vercel.app/api` once `member4-backend` is deployed, and add this
dashboard's address to the backend's `CORS_ORIGINS`. Leave them unset to deploy the demo.
