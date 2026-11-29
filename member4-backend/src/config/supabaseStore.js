// Supabase PostgreSQL implementation of the store interface used by shared/services.js.
// Uses the service-role key, so it bypasses RLS: authorization is enforced in the
// API layer (requirePermission + services). RLS policies in the migration are a
// second line of defence for any direct client access.
import { createClient } from '@supabase/supabase-js';

const PAGE = 1000;

// Generated / database-managed columns we must never write.
const READ_ONLY = { incidents: ['code'] };

export function createSupabaseStore({ url, serviceRoleKey }) {
  const db = createClient(url, serviceRoleKey, { auth: { persistSession: false, autoRefreshToken: false } });
  const strip = (t, row) => {
    const r = { ...row };
    for (const c of READ_ONLY[t] || []) delete r[c];
    return r;
  };
  const fail = (t, op, error) => {
    const e = new Error(`Database error (${t}.${op}): ${error.message}`);
    e.status = 500;
    throw e;
  };

  return {
    kind: 'supabase',
    client: db,
    async list(t, where = {}) {
      const out = [];
      for (let from = 0; ; from += PAGE) {
        let q = db.from(t).select('*').range(from, from + PAGE - 1).order('id', { ascending: true });
        for (const [k, v] of Object.entries(where)) q = v === null ? q.is(k, null) : q.eq(k, v);
        const { data, error } = await q;
        if (error) fail(t, 'list', error);
        out.push(...data);
        if (data.length < PAGE) break;
      }
      return out;
    },
    // Counts rows without fetching them (used for the sign-in lockout).
    async count(t, where = {}, since = null) {
      let q = db.from(t).select('id', { count: 'exact', head: true });
      for (const [k, v] of Object.entries(where)) q = v === null ? q.is(k, null) : q.eq(k, v);
      if (since) q = q.gte(since[0], since[1]);
      const { count, error } = await q;
      if (error) fail(t, 'count', error);
      return count ?? 0;
    },
    async get(t, id) {
      const { data, error } = await db.from(t).select('*').eq('id', id).maybeSingle();
      if (error) {
        if (error.code === '22P02') return null; // invalid id format (e.g. text for bigint)
        fail(t, 'get', error);
      }
      return data;
    },
    async insert(t, row) {
      const { data, error } = await db.from(t).insert(strip(t, row)).select().single();
      if (error) fail(t, 'insert', error);
      return data;
    },
    async update(t, id, patch) {
      const { data, error } = await db.from(t).update(strip(t, patch)).eq('id', id).select().maybeSingle();
      if (error) fail(t, 'update', error);
      return data;
    },
  };
}
