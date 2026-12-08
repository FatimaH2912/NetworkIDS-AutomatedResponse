// Sends Member 3's incidents (in Member 3's own format) to the running backend.
// Usage: npm run demo:analytics -- [file.json]
//   file.json: Member 3's ingestAlerts() result, a list of incidents, or one incident.
//   Default: tests/fixtures/incidents-with-evidence.json (real Member 3 output on Members 1 and 2's samples).
import 'dotenv/config';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const API = process.env.API_URL || `http://localhost:${process.env.PORT || 4000}/api`;
const KEY = process.env.INGEST_API_KEY || 'dev-ingest-key';
const file = process.argv[2] || fileURLToPath(new URL('../tests/fixtures/incidents-with-evidence.json', import.meta.url));

const res = await fetch(`${API}/ingest/analytics-incidents`, {
  method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Ingest-Key': KEY }, body: readFileSync(file, 'utf8'),
});
const out = await res.json();
if (!res.ok) { console.error(res.status, out); process.exit(1); }
console.log(`created ${out.created}, merged ${out.merged}, skipped ${out.skipped}, rejected ${out.rejected}`);
for (const r of out.results) {
  console.log(`  ${r.result.padEnd(8)} ${String(r.code || r.incident_id).padEnd(10)} risk ${r.risk_score ?? '-'}  ${(r.sources || []).join('+')}  ${r.auto_response ? r.auto_response.action : r.reason || JSON.stringify(r.errors || '')}`);
}
