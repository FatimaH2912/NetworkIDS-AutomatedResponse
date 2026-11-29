# Member 5: Dashboard and Deployment

React security dashboard (Vite) for the Hybrid Network IDS. It runs on its own with demo data
now, and switches to Member 4's backend with one setting.

## Run it

Node.js 20 or newer.

```sh
cd member5-dashboard
npm install
npm run dev        # http://localhost:5173, demo mode (no backend needed)
npm run build      # static files in dist/ (what Vercel serves)
```

Demo accounts (demo mode only): `admin@ids.lab`, `analyst@ids.lab`, `viewer@ids.lab`, all with
password `LabDemo#2026` (set in `shared/seed.js`). The sign-in page lists them in demo mode.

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
| `src/pages/` | Overview, Incidents, Incident investigation, Attack analytics, Response (blocklist and watchlist), Reports, Detection rules, Users and roles, Audit log, Sign in, Reset password |
| `src/components/` | Layout and navigation, command bar (⌘K), shared UI pieces, sign-in scene |
| `src/charts/` | Empty for now: the Recharts charts live inside the Overview and Analytics pages |
| `src/services/client.js` | The one API client. Every backend call is listed in it. |
| `src/mock-api/demo.js` | Demo backend used when `VITE_DATA_MODE=demo` |
| `src/lib/` | Session and sign-in state, formatting helpers |
| `shared/` | Roles and permissions (`rbac.js`), statuses and attack types (`constants.js`), incident lifecycle and response policy (`services.js`), demo seed data. Used by demo mode, so the dashboard behaves the same as the real API. |
| `tests/` | UI tests (none yet) |

Pages are shown or hidden by role using `shared/rbac.js`. That is only for display: the backend
must enforce the same permissions on every route.

## What the dashboard needs from the backend (for Member 4)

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

Values the dashboard expects:

- Roles: `ADMIN`, `ANALYST`, `VIEWER`
- Statuses: `NEW`, `INVESTIGATING`, `CONTAINED`, `RESOLVED`, `FALSE_POSITIVE`
- Attack types: `PORT_SCAN`, `BRUTE_FORCE`, `DOS`, `SUSPICIOUS`
- Severity: `LOW` (0–30), `MEDIUM` (31–60), `HIGH` (61–80), `CRITICAL` (81–100), from the risk score

These differ from some of the examples in `shared/contracts/` (for example `"Port Scan"` there).
The group should agree on one form; changing it on the dashboard side is a small edit in
`shared/constants.js`.

The exact shapes are easiest to see in `shared/services.js`, which demo mode runs: a backend that
returns what it returns will work with the dashboard unchanged.

## Not included yet

- **Wazuh view:** not built. It needs Member 2's Wazuh data and a backend route for it.
- **UI tests:** `tests/` is empty.

## Deploy to Vercel

Import the repo on Vercel with **Root Directory** `member5-dashboard`. `vercel.json` here sets
the Vite build and sends every page path to `index.html`, so links work on reload. Set `VITE_DATA_MODE=api` and `VITE_API_URL` once Member 4's backend is
deployed; leave them unset to deploy the demo.
