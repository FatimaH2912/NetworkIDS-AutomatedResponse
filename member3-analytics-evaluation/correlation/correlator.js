// correlator.js
// PIECE 5: remove duplicate alerts and merge related alerts into incidents.
//
// Rules:
//   - DEDUPLICATION: the exact same alert sent twice is counted once.
//   - CORRELATION: alerts from the SAME source IP that are close in time
//     (gap smaller than windowMs) become ONE incident. If one came from the
//     network sensor and one from Wazuh, the incident lists both sources and
//     gets the correlation bonus in scoring.js.

const defaultConfig = require("../config");
const { summarize, classify } = require("../classification/classifier");
const { scoreIncident } = require("../risk-scoring/scoring");

// Removes exact duplicates (same id, or same content from the same source).
function dedupe(alerts) {
  const seen = new Set();
  const unique = [];
  for (const a of alerts) {
    const key = [
      a.source,
      a.src_ip,
      a.timestamp,
      [...a.dst_ports].sort((x, y) => x - y).join(","),
      a.event_count,
    ].join("|");
    if (seen.has(a.alert_id) || seen.has(key)) continue;
    seen.add(a.alert_id);
    seen.add(key);
    unique.push(a);
  }
  return unique;
}

// Splits one IP's alerts (sorted by time) into groups. A new group starts
// whenever the gap since the previous alert is bigger than the window.
function splitIntoSessions(sortedAlerts, windowMs) {
  const sessions = [];
  let current = [];
  let lastMs = null;
  for (const a of sortedAlerts) {
    const ms = Date.parse(a.timestamp);
    if (lastMs !== null && ms - lastMs > windowMs) {
      sessions.push(current);
      current = [];
    }
    current.push(a);
    lastMs = ms;
  }
  if (current.length) sessions.push(current);
  return sessions;
}

// Main function. mode lets you compare the three setups for evaluation:
//   "network" = only network alerts, "wazuh" = only Wazuh alerts, "hybrid" = both.
function buildIncidents(alerts, options = {}) {
  const cfg = options.cfg || defaultConfig;
  const mode = options.mode || "hybrid";

  let usable = alerts;
  if (mode === "network") usable = alerts.filter((a) => a.source === "network");
  if (mode === "wazuh") usable = alerts.filter((a) => a.source === "wazuh");

  usable = dedupe(usable);

  // Group by source IP
  const byIp = {};
  for (const a of usable) {
    if (!byIp[a.src_ip]) byIp[a.src_ip] = [];
    byIp[a.src_ip].push(a);
  }

  const incidents = [];
  for (const ip of Object.keys(byIp)) {
    const sorted = byIp[ip].sort((x, y) => Date.parse(x.timestamp) - Date.parse(y.timestamp));
    for (const session of splitIntoSessions(sorted, cfg.windowMs)) {
      const summary = summarize(session);
      const { attackType, matched } = classify(summary, cfg);

      // Normal traffic does not become an incident.
      if (attackType === "NORMAL") continue;

      const risk = scoreIncident(summary, attackType, matched, cfg);
      incidents.push({
        incident_id: `INC-${ip}-${Date.parse(summary.first_seen)}`,
        src_ip: ip,
        attack_type: attackType,
        also_matched: matched.filter((m) => m !== attackType),
        risk_score: risk.score,
        risk_band: risk.band,
        sources: summary.sources,
        correlated: summary.sources.length > 1,
        first_seen: summary.first_seen,
        last_seen: summary.last_seen,
        alert_ids: session.map((a) => a.alert_id),
        summary,
        factors: risk.factors,
        bonus: risk.bonus,
      });
    }
  }

  // Highest risk first
  return incidents.sort((a, b) => b.risk_score - a.risk_score);
}

module.exports = { dedupe, splitIntoSessions, buildIncidents };
