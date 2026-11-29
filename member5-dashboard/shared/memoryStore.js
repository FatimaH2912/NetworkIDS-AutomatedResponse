// In-memory implementation of the store interface. Used for the mock/demo mode
// (backend without Supabase credentials, and the dashboard's in-browser demo).
// The Supabase store (backend/src/store/supabaseStore.js) implements the same API:
//   list(table, where?)  get(table, id)  insert(table, row)  update(table, id, patch)
//   count(table, where?, since?)   since = [column, isoTimestamp]: rows with column >= timestamp

export const TABLES = [
  'users', 'network_events', 'incidents', 'alerts', 'evidence', 'incident_events',
  'responses', 'blocklist', 'watchlist', 'audit_logs', 'detection_rules', 'traffic_stats',
  'wazuh_agents', 'wazuh_active_responses',
];

const clone = (v) => (v === undefined ? v : JSON.parse(JSON.stringify(v)));

export function createMemoryStore(seed = {}) {
  const data = {};
  const seq = {};
  for (const t of TABLES) {
    data[t] = clone(seed[t] || []);
    seq[t] = data[t].reduce((m, r) => Math.max(m, Number(r.id) || 0), 0);
  }
  const table = (t) => {
    if (!data[t]) throw new Error(`Unknown table ${t}`);
    return data[t];
  };
  const matches = (row, where) => Object.entries(where).every(([k, v]) => row[k] === v);

  return {
    kind: 'memory',
    async list(t, where = {}) {
      return clone(table(t).filter((r) => matches(r, where)));
    },
    async count(t, where = {}, since = null) {
      return table(t).filter((r) => matches(r, where) && (!since || (r[since[0]] && r[since[0]] >= since[1]))).length;
    },
    async get(t, id) {
      return clone(table(t).find((r) => String(r.id) === String(id)) || null);
    },
    async insert(t, row) {
      const now = new Date().toISOString();
      const rec = { created_at: now, ...clone(row), id: row.id ?? ++seq[t] };
      if (t === 'incidents') {
        rec.code = rec.code || `INC-${String(rec.id).padStart(4, '0')}`;
        rec.updated_at = rec.updated_at || now;
      }
      table(t).push(rec);
      return clone(rec);
    },
    async update(t, id, patch) {
      const rec = table(t).find((r) => String(r.id) === String(id));
      if (!rec) return null;
      Object.assign(rec, clone(patch));
      if (t === 'incidents') rec.updated_at = new Date().toISOString();
      return clone(rec);
    },
  };
}
