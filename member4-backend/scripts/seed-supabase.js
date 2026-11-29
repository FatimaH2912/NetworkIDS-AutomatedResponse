// Loads the demo dataset (mock-data/seed.js) into a Supabase project so the dashboard has
// data to show before the real detection pipeline is connected.
// Usage: cd member4-backend && npm run seed:supabase      (requires SUPABASE_* in member4-backend/.env)
// Users are NOT created here (they need Supabase Auth accounts); user references become null.
import { config } from '../src/config/index.js';
import { createSupabaseStore } from '../src/config/supabaseStore.js';
import { buildSeed } from '../mock-data/seed.js';

if (!config.supabase.url || !config.supabase.serviceRoleKey) {
  console.error('Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in member4-backend/.env first.');
  process.exit(1);
}
const store = createSupabaseStore(config.supabase);
const seed = buildSeed(new Date());
const existing = await store.list('incidents');
if (existing.length && !process.argv.includes('--force')) {
  console.error(`The incidents table already has ${existing.length} rows. Re-run with --force to add demo data anyway.`);
  process.exit(1);
}

const strip = ({ id, created_at, ...r }) => r;
const map = { incidents: new Map(), responses: new Map(), network_events: new Map() };

for (const ne of seed.network_events) {
  const row = await store.insert('network_events', { ...strip(ne), incident_id: null, created_at: ne.created_at });
  map.network_events.set(ne.id, row.id);
}
for (const inc of seed.incidents) {
  const { code, ...rest } = strip(inc);
  const row = await store.insert('incidents', { ...rest, network_event_id: map.network_events.get(inc.network_event_id) ?? null, created_at: inc.created_at });
  map.incidents.set(inc.id, row.id);
}
for (const ne of seed.network_events) {
  if (ne.incident_id) await store.update('network_events', map.network_events.get(ne.id), { incident_id: map.incidents.get(ne.incident_id) });
}
const inc = (id) => (id == null ? null : map.incidents.get(id) ?? null);
for (const t of ['alerts', 'evidence', 'incident_events']) {
  for (const r of seed[t]) await store.insert(t, { ...strip(r), incident_id: inc(r.incident_id) });
  console.log(`  ${t}: ${seed[t].length}`);
}
for (const r of seed.responses) {
  const row = await store.insert('responses', { ...strip(r), incident_id: inc(r.incident_id), performed_by: null, created_at: r.created_at });
  map.responses.set(r.id, row.id);
}
for (const b of seed.blocklist) await store.insert('blocklist', { ...strip(b), incident_id: inc(b.incident_id), response_id: map.responses.get(b.response_id) ?? null, created_at: b.created_at });
for (const w of seed.watchlist) await store.insert('watchlist', { ...strip(w), incident_id: inc(w.incident_id), created_at: w.created_at });
// Wazuh agents (skipping ones already registered) and their active responses.
const haveAgents = new Set((await store.list('wazuh_agents')).map((a) => a.agent_id));
for (const a of seed.wazuh_agents) if (!haveAgents.has(a.agent_id)) await store.insert('wazuh_agents', strip(a));
for (const x of seed.wazuh_active_responses) await store.insert('wazuh_active_responses', { ...strip(x), incident_id: inc(x.incident_id), response_id: map.responses.get(x.response_id) ?? null });
console.log(`  wazuh: ${seed.wazuh_agents.length} agents, ${seed.wazuh_active_responses.length} active responses`);
for (const a of seed.audit_logs) await store.insert('audit_logs', { ...strip(a), user_id: null });
const haveTraffic = new Set((await store.list('traffic_stats')).map((t) => new Date(t.bucket).toISOString()));
for (const t of seed.traffic_stats) if (!haveTraffic.has(t.bucket)) await store.insert('traffic_stats', strip(t));
const haveRules = new Set((await store.list('detection_rules')).map((r) => r.key));
for (const r of seed.detection_rules) if (!haveRules.has(r.key)) await store.insert('detection_rules', strip(r));
console.log(`Loaded ${seed.incidents.length} incidents, ${seed.responses.length} responses, ${seed.audit_logs.length} audit entries.`);
