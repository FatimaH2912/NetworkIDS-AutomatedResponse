// store.supabase.js
// Same functions as store.memory.js, but saves to a Supabase (PostgreSQL) database.
//
// NOT TESTED against a live database: it needs @supabase/supabase-js and a real
// Supabase project. Create the tables first with supabase_schema.sql.
// Member 4 (backend) can adjust table or column names here if they differ.
//
// Use the SERVICE ROLE key, and only on the server (never in the React app).

const { createClient } = require("@supabase/supabase-js");

function createSupabaseStore(url = process.env.SUPABASE_URL, key = process.env.SUPABASE_SERVICE_KEY) {
  if (!url || !key) throw new Error("Set SUPABASE_URL and SUPABASE_SERVICE_KEY");
  const db = createClient(url, key);

  // Small helper: throw a readable error if Supabase reports one.
  const check = ({ data, error }, what) => {
    if (error) throw new Error(`Supabase ${what} failed: ${error.message}`);
    return data;
  };

  return {
    async saveAlerts(list) {
      if (list.length === 0) return;
      // upsert = insert, or replace if the same alert_id already exists (dedup)
      check(await db.from("alerts").upsert(list, { onConflict: "alert_id" }), "saveAlerts");
    },

    async listAlerts() {
      return check(await db.from("alerts").select("*").order("timestamp", { ascending: true }), "listAlerts");
    },

    async getAlertsForIp(ip) {
      return check(await db.from("alerts").select("*").eq("src_ip", ip), "getAlertsForIp");
    },

    async getAlertsByIds(ids) {
      if (ids.length === 0) return [];
      return check(await db.from("alerts").select("*").in("alert_id", ids), "getAlertsByIds");
    },

    async upsertIncident(inc) {
      const existing = check(
        await db.from("incidents").select("status, created_at").eq("incident_id", inc.incident_id).maybeSingle(),
        "read incident"
      );
      const now = new Date().toISOString();
      const row = {
        ...inc,
        status: existing ? existing.status : "open",
        created_at: existing ? existing.created_at : now,
        updated_at: now,
      };
      check(await db.from("incidents").upsert(row, { onConflict: "incident_id" }), "upsertIncident");
      return { incident: row, isNew: !existing };
    },

    async listIncidents() {
      return check(await db.from("incidents").select("*").order("risk_score", { ascending: false }), "listIncidents");
    },

    async getIncident(id) {
      return check(await db.from("incidents").select("*").eq("incident_id", id).maybeSingle(), "getIncident");
    },

    async setIncidentStatus(id, status) {
      const rows = check(
        await db.from("incidents").update({ status, updated_at: new Date().toISOString() }).eq("incident_id", id).select(),
        "setIncidentStatus"
      );
      return rows && rows[0] ? rows[0] : null;
    },

    async addBlock(entry) {
      check(await db.from("blocklist").insert(entry), "addBlock");
    },
    // Latest block entry for this IP gets a new status (requested -> active -> removed).
    // Matches on src_ip + created_at, so it works without knowing the table's id column.
    async updateBlockStatus(ip, status) {
      const rows = check(
        await db.from("blocklist").select("*").eq("src_ip", ip).order("created_at", { ascending: false }).limit(1),
        "updateBlockStatus read"
      );
      if (!rows || rows.length === 0) return null;
      const latest = rows[0];
      check(
        await db.from("blocklist").update({ status }).eq("src_ip", ip).eq("created_at", latest.created_at),
        "updateBlockStatus"
      );
      return { ...latest, status };
    },
    async listBlocklist() {
      return check(await db.from("blocklist").select("*").order("created_at", { ascending: false }), "listBlocklist");
    },

    async addAudit(entry) {
      check(await db.from("audit_log").insert(entry), "addAudit");
    },
    async listAudit() {
      return check(await db.from("audit_log").select("*").order("at", { ascending: false }), "listAudit");
    },
  };
}

module.exports = { createSupabaseStore };