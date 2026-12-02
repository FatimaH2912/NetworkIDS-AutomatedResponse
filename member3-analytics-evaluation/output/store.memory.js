// store.memory.js
// A "store" is where alerts, incidents, the blocklist and the audit log are kept.
// This one keeps everything in memory (it is forgotten when the program stops).
// It is perfect for tests and demos. store.supabase.js has the SAME functions
// but saves to the real database, so the rest of the code never changes.

function createMemoryStore() {
  const alerts = new Map(); // alert_id -> alert
  const incidents = new Map(); // incident_id -> incident
  const blocklist = [];
  const audit = [];

  return {
    async saveAlerts(list) {
      for (const a of list) alerts.set(a.alert_id, a);
    },

    async listAlerts() {
      return [...alerts.values()];
    },

    async getAlertsForIp(ip) {
      return [...alerts.values()].filter((a) => a.src_ip === ip);
    },

    async getAlertsByIds(ids) {
      return ids.map((id) => alerts.get(id)).filter(Boolean);
    },

    // Insert a new incident, or update an existing one. A new incident gets
    // status "open" and created_at; an existing one keeps its status and created_at.
    // Returns { incident, isNew }.
    async upsertIncident(inc) {
      const old = incidents.get(inc.incident_id);
      const now = new Date().toISOString();
      const saved = {
        ...inc,
        status: old ? old.status : "open",
        created_at: old ? old.created_at : now,
        updated_at: now,
      };
      incidents.set(inc.incident_id, saved);
      return { incident: saved, isNew: !old };
    },

    async listIncidents() {
      return [...incidents.values()].sort((a, b) => b.risk_score - a.risk_score);
    },

    async getIncident(id) {
      return incidents.get(id) || null;
    },

    async setIncidentStatus(id, status) {
      const inc = incidents.get(id);
      if (!inc) return null;
      inc.status = status;
      inc.updated_at = new Date().toISOString();
      return inc;
    },

    async addBlock(entry) {
      blocklist.push({ ...entry, created_at: new Date().toISOString() });
    },
    // Latest block entry for this IP gets a new status (requested -> active -> removed).
    async updateBlockStatus(ip, status) {
      const entry = [...blocklist].reverse().find((b) => b.src_ip === ip);
      if (!entry) return null;
      entry.status = status;
      entry.updated_at = new Date().toISOString();
      return entry;
    },
    async listBlocklist() {
      return [...blocklist];
    },

    async addAudit(entry) {
      audit.push({ ...entry, at: new Date().toISOString() });
    },
    async listAudit() {
      return [...audit];
    },
  };
}

module.exports = { createMemoryStore };