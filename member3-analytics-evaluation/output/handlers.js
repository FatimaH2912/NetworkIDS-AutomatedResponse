// handlers.js
// The "what happens when alerts arrive" logic, written WITHOUT Express so it can
// be tested directly. server.js is just a thin wrapper that calls these functions.
//
//   raw alerts -> convert -> validate -> save -> rebuild incidents for each
//   affected IP -> save incidents -> if risk is high, request a controlled block

const defaultConfig = require("../config");
const { validateAlert } = require("../mock-input/schema");
const { convertOne: convertRaw } = require("../mock-input/converters");
const { buildIncidents } = require("../correlation/correlator");

const VALID_STATUSES = ["open", "investigating", "resolved", "false_positive"];

// Converts ONE raw alert. Returns { alert } or { problems }.
// format "auto" (default) works out for itself whether the alert is in the group
// format (Members 1 and 2), raw Wazuh, or already in Member 3's own format.
function convertOne(raw, format) {
  try {
    const alert = convertRaw(raw, format);
    const problems = validateAlert(alert);
    return problems.length ? { problems } : { alert };
  } catch (err) {
    return { problems: ["could not convert alert: " + err.message] };
  }
}

// Test 6 chain: Detection -> Risk -> Critical alert -> Controlled block -> Audit log.
// IMPORTANT: this only REQUESTS a block (a row in the blocklist with status
// "requested"). Member 2's Wazuh Active Response is what actually carries it
// out on the test machines.
async function handleResponse(store, incident, cfg) {
  if (incident.risk_score < cfg.blockThreshold) return null;

  const audit = await store.listAudit();
  const logged = (action) =>
    audit.some((a) => a.incident_id === incident.incident_id && a.action === action);

  if (!logged("CRITICAL_ALERT")) {
    await store.addAudit({
      action: "CRITICAL_ALERT",
      incident_id: incident.incident_id,
      src_ip: incident.src_ip,
      detail: `risk ${incident.risk_score} (${incident.risk_band}), type ${incident.attack_type}`,
    });
  }

  // Do not repeat a decision already made for this incident.
  const blocks = await store.listBlocklist();
  if (blocks.some((b) => b.incident_id === incident.incident_id)) return null;
  if (logged("BLOCK_SKIPPED")) return null;

  // Safety checks: only designated test systems, never protected addresses.
  const targets = incident.summary.targets;
  let skipReason = null;
  if (cfg.neverBlock.includes(incident.src_ip)) skipReason = "source is on the never-block list";
  else if (targets.length === 0) skipReason = "no target systems known";
  else if (!targets.every((t) => cfg.designatedTargets.includes(t)))
    skipReason = "a targeted system is not a designated test system";

  if (skipReason) {
    await store.addAudit({
      action: "BLOCK_SKIPPED",
      incident_id: incident.incident_id,
      src_ip: incident.src_ip,
      detail: skipReason,
    });
    return { skipped: skipReason };
  }

  const expires = new Date(Date.now() + cfg.blockMinutes * 60 * 1000).toISOString();
  await store.addBlock({
    incident_id: incident.incident_id,
    src_ip: incident.src_ip,
    status: "requested", // Member 2's Active Response changes this to "active"
    reason: `${incident.attack_type}, risk ${incident.risk_score}`,
    expires_at: expires,
  });
  await store.addAudit({
    action: "BLOCK_REQUESTED",
    incident_id: incident.incident_id,
    src_ip: incident.src_ip,
    detail: `temporary block until ${expires}`,
  });
  return { requested: true, expires_at: expires };
}

// Main entry point used by POST /alerts.
async function ingestAlerts(store, rawList, options = {}) {
  const cfg = options.cfg || defaultConfig;
  const format = options.format || "auto"; // "auto" | "group" | "shared" | "wazuh" | "network"
  const list = Array.isArray(rawList) ? rawList : [rawList];

  const valid = [];
  const rejected = [];
  list.forEach((raw, index) => {
    const result = convertOne(raw, format);
    if (result.alert) valid.push(result.alert);
    else rejected.push({ index, problems: result.problems });
  });

  await store.saveAlerts(valid);

  // Rebuild incidents for every IP that just received alerts.
  const ips = [...new Set(valid.map((a) => a.src_ip))];
  const touched = [];
  for (const ip of ips) {
    const allForIp = await store.getAlertsForIp(ip);
    for (const inc of buildIncidents(allForIp, { cfg })) {
      const { incident, isNew } = await store.upsertIncident(inc);
      const response = await handleResponse(store, incident, cfg);
      touched.push({ incident, isNew, response });
    }
  }

  return { accepted: valid.length, rejected, incidents: touched };
}

// Member 2's Wazuh Active Response reports what it actually did, e.g.
//   { response_id, action: "block" | "unblock", source_ip, status: "completed", timestamp }
// This moves our blocklist entry from "requested" to "active" (or "removed") and
// writes an audit entry, so Test 6 can show the whole chain.
async function ingestResponses(store, rawList) {
  const list = Array.isArray(rawList) ? rawList : [rawList];
  const results = [];
  for (const r of list) {
    const ip = r && (r.source_ip || r.src_ip);
    if (!ip || !["block", "unblock"].includes(r.action)) {
      results.push({ response_id: r && r.response_id, ignored: "needs source_ip and action block|unblock" });
      continue;
    }
    const done = r.status === "completed";
    const status = !done ? "failed" : r.action === "block" ? "active" : "removed";
    const updated = await store.updateBlockStatus(ip, status);
    await store.addAudit({
      action: done ? (r.action === "block" ? "BLOCK_ACTIVE" : "BLOCK_REMOVED") : "BLOCK_FAILED",
      src_ip: ip,
      incident_id: updated ? updated.incident_id : null,
      detail: `Wazuh response ${r.response_id || ""} on ${r.agent_name || "agent"}: ${r.action} ${r.status}`,
    });
    results.push({ response_id: r.response_id, src_ip: ip, status, matched_block: Boolean(updated) });
  }
  return results;
}

// Used by GET /incidents/:id : the incident plus its evidence (raw alerts).
async function getIncidentWithEvidence(store, id) {
  const incident = await store.getIncident(id);
  if (!incident) return null;
  const evidence = await store.getAlertsByIds(incident.alert_ids);
  return { ...incident, evidence };
}

module.exports = { ingestAlerts, ingestResponses, getIncidentWithEvidence, handleResponse, VALID_STATUSES };