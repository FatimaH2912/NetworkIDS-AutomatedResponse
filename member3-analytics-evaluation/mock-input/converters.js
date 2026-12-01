// converters.js
// Turns the RAW alerts of Member 1 (network) and Member 2 (Wazuh) into the
// shared alert format from schema.js.
//
// ASSUMPTION WARNING: Members 1 and 2 have not delivered their code yet.
//  - fromWazuhAlert follows the normal layout of Wazuh's alerts.json
//    (timestamp, rule.{id,level,description,groups}, agent.{name,ip}, data.srcip).
//    Member 2's ingestion service may already do this conversion; if so, you
//    can skip this file for their alerts. Check against their real sample.
//  - fromNetworkAlert accepts several likely field names. When Member 1 sends
//    real samples, edit the FIELD_ALIASES list below to match.

const { createAlert } = require("./schema");

// ---------- Wazuh ----------
// Wazuh rule levels run 0..15. We turn that into a confidence from 0 to 1.
const confidenceFromLevel = (level) => Math.max(0, Math.min(1, (Number(level) || 0) / 15));

function fromWazuhAlert(raw) {
  const rule = raw.rule || {};
  const groups = rule.groups || [];
  const desc = (rule.description || "").toLowerCase();
  const data = raw.data || {};

  const isFailedLogin =
    groups.includes("authentication_failed") ||
    groups.includes("authentication_failures") ||
    desc.includes("failed") ||
    desc.includes("authentication failure");

  const isInvalidUser = groups.includes("invalid_login") || desc.includes("invalid user");

  // SSH is the main service in the project; use the port from the data if present.
  const port = data.dstport ? Number(data.dstport) : groups.includes("sshd") ? 22 : null;

  return createAlert({
    alert_id: raw.id ? `wazuh-${raw.id}` : undefined,
    source: "wazuh",
    src_ip: data.srcip || data.src_ip,
    timestamp: new Date(raw.timestamp).toISOString(),
    dst_ips: raw.agent && raw.agent.ip ? [raw.agent.ip] : [],
    dst_ports: port ? [port] : [],
    protocol: "tcp",
    event_count: 1, // one Wazuh alert = one event; the classifier adds them up per IP
    failed_auths: isFailedLogin || isInvalidUser ? 1 : 0,
    window_seconds: 1,
    detection_confidence: confidenceFromLevel(rule.level),
    hint: isInvalidUser ? "suspicious" : "",
    description: `[rule ${rule.id}] ${rule.description || ""}`.trim(),
  });
}

// ---------- Network ----------
// Alternative names Member 1 might use for each field. First match wins.
const FIELD_ALIASES = {
  src_ip: ["src_ip", "srcip", "source_ip", "ip.src"],
  timestamp: ["timestamp", "time", "frame.time", "detected_at"],
  dst_ips: ["dst_ips", "targets", "dst_ip_list"],
  dst_ip: ["dst_ip", "destination_ip", "ip.dst", "target"],
  dst_ports: ["dst_ports", "ports", "target_ports"],
  event_count: ["event_count", "count", "connections", "events"],
  bytes: ["bytes", "total_bytes", "frame.len"],
  packets: ["packets", "packet_count", "total_packets"],
  window_seconds: ["window_seconds", "window", "duration"],
  detection_confidence: ["detection_confidence", "confidence", "score"],
};

function pick(raw, name) {
  for (const key of FIELD_ALIASES[name]) {
    if (raw[key] !== undefined) return raw[key];
  }
  return undefined;
}

function fromNetworkAlert(raw) {
  const ports = pick(raw, "dst_ports");
  const ips = pick(raw, "dst_ips");
  const oneIp = pick(raw, "dst_ip");
  const ts = pick(raw, "timestamp");
  const portList = Array.isArray(ports) ? ports.map(Number) : ports !== undefined ? [Number(ports)] : [];

  return createAlert({
    alert_id: raw.alert_id || raw.id,
    source: "network",
    src_ip: pick(raw, "src_ip"),
    timestamp: ts ? new Date(typeof ts === "number" && ts < 1e12 ? ts * 1000 : ts).toISOString() : undefined,
    dst_ips: Array.isArray(ips) ? ips : oneIp ? [oneIp] : [],
    dst_ports: portList,
    event_count: Number(pick(raw, "event_count")) || portList.length || 1,
    bytes: Number(pick(raw, "bytes")) || 0,
    packets: Number(pick(raw, "packets")) || 0,
    window_seconds: Number(pick(raw, "window_seconds")) || 60,
    detection_confidence:
      pick(raw, "detection_confidence") === undefined ? 0.7 : Number(pick(raw, "detection_confidence")),
    description: raw.description || raw.type || "",
  });
}

// Converts a list of raw alerts according to "format".
// format: "shared" (already correct), "wazuh", or "network".
function convertAll(rawList, format) {
  if (format === "wazuh") return rawList.map(fromWazuhAlert);
  if (format === "network") return rawList.map(fromNetworkAlert);
  return rawList; // shared format: use as is
}

module.exports = { fromWazuhAlert, fromNetworkAlert, convertAll, confidenceFromLevel };
