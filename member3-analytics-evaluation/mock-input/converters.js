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

// converters.js
// Converts raw Member 1 network alerts and Member 2 Wazuh alerts
// into Member 3's shared alert format.

const { createAlert } = require("./schema");

// ---------- Helpers ----------

function firstDefined(...values) {
  return values.find((value) => value !== undefined && value !== null);
}

function toNumber(value, fallback = 0) {
  if (value === undefined || value === null || value === "") {
    return fallback;
  }

  const number = Number(value);
  return Number.isFinite(number) ? number : fallback;
}

function normalizeTimestamp(value) {
  if (!value) return new Date().toISOString();

  const date =
    typeof value === "number" && value < 1e12
      ? new Date(value * 1000)
      : new Date(value);

  if (Number.isNaN(date.getTime())) {
    throw new Error(`Invalid alert timestamp: ${value}`);
  }

  return date.toISOString();
}

// ---------- Wazuh ----------

// Wazuh rule levels run from 0 to 15.
// Convert the level into a confidence between 0 and 1.
const confidenceFromLevel = (level) =>
  Math.max(0, Math.min(1, (Number(level) || 0) / 15));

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

  const isInvalidUser =
    groups.includes("invalid_login") ||
    desc.includes("invalid user");

  const port = data.dstport
    ? Number(data.dstport)
    : groups.includes("sshd")
      ? 22
      : null;

  return createAlert({
    alert_id: raw.id ? `wazuh-${raw.id}` : undefined,
    source: "wazuh",
    src_ip: data.srcip || data.src_ip,
    timestamp: normalizeTimestamp(raw.timestamp),
    dst_ips: raw.agent?.ip ? [raw.agent.ip] : [],
    dst_ports: port ? [port] : [],
    protocol: "tcp",
    event_count: 1,
    failed_auths: isFailedLogin || isInvalidUser ? 1 : 0,
    window_seconds: 1,
    detection_confidence: confidenceFromLevel(rule.level),
    hint: isInvalidUser ? "suspicious" : "",
    rule_id: String(rule.id || ""),
    raw_type: "",
    evidence: {
      wazuh_groups: groups,
      agent: raw.agent || {},
      data,
    },
    description: `[rule ${rule.id}] ${rule.description || ""}`.trim(),
  });
}

// ---------- Network ----------

// These aliases cover the top-level names used by Member 1
// and some alternative names used by earlier test data.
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
    if (raw[key] !== undefined && raw[key] !== null) {
      return raw[key];
    }
  }

  return undefined;
}

function fromNetworkAlert(raw) {
  if (!raw || typeof raw !== "object") {
    throw new Error("Network alert must be an object");
  }

  const evidence =
    raw.evidence && typeof raw.evidence === "object"
      ? raw.evidence
      : {};

  // Source and destination.
  const srcIp = pick(raw, "src_ip");
  const ips = pick(raw, "dst_ips");
  const oneIp = pick(raw, "dst_ip");

  const dstIps = Array.isArray(ips)
    ? ips
    : ips
      ? [ips]
      : oneIp
        ? [oneIp]
        : [];

  // Actual destination port numbers, if supplied.
  const rawPorts = pick(raw, "dst_ports");

  const evidencePort = firstDefined(
    evidence.dstport,
    evidence.dst_port
  );

  const portValues =
    rawPorts !== undefined
      ? Array.isArray(rawPorts)
        ? rawPorts
        : [rawPorts]
      : evidencePort !== undefined
        ? [evidencePort]
        : [];

  const dstPorts = portValues
    .map((port) => toNumber(port, NaN))
    .filter((port) => Number.isInteger(port) && port >= 0 && port <= 65535);

  // A count of distinct ports is not the same as a list of port numbers.
  const distinctPorts = toNumber(
    firstDefined(
      evidence.distinct_ports,
      raw.distinct_ports
    ),
    dstPorts.length
  );

  // Connections are the most useful event count for repeated-connection
  // and brute-force classification.
  const eventCount = toNumber(
    firstDefined(
      evidence.connection_count,
      pick(raw, "event_count")
    ),
    1
  );

  // Preserve packet counts from nested evidence.
  const packets = toNumber(
    firstDefined(
      evidence.packet_count,
      pick(raw, "packets")
    ),
    0
  );

  const bytes = toNumber(
    firstDefined(
      evidence.bytes,
      evidence.total_bytes,
      pick(raw, "bytes")
    ),
    0
  );

  // Member 1 uses window_seconds for some alerts and duration_seconds
  // for others.
  const windowSeconds = toNumber(
    firstDefined(
      evidence.window_seconds,
      evidence.duration_seconds,
      pick(raw, "window_seconds")
    ),
    60
  );

  // Preserve the detector's original classification information.
  const ruleId = String(raw.rule_id || "");
  const rawType = String(raw.raw_type || raw.type || "");

  // Mark suspicious activity so Member 3's classifier can recognise it.
  const hint =
    rawType.toLowerCase() === "suspicious_activity"
      ? "suspicious"
      : raw.hint || "";

  const confidenceValue = pick(raw, "detection_confidence");

  const descriptionParts = [
    raw.description,
    ruleId ? `Rule: ${ruleId}` : "",
    rawType ? `Type: ${rawType}` : "",
  ].filter(Boolean);

  return createAlert({
    alert_id: raw.alert_id || raw.id,
    source: "network",
    src_ip: srcIp,
    timestamp: normalizeTimestamp(pick(raw, "timestamp")),
    dst_ips: dstIps,
    dst_ports: dstPorts,
    protocol: evidence.protocol || raw.protocol || "tcp",

    event_count: eventCount,
    failed_auths: toNumber(evidence.failed_auths, 0),
    bytes,
    packets,
    window_seconds: windowSeconds,

    distinct_ports: distinctPorts,
    rule_id: ruleId,
    raw_type: rawType,
    evidence: { ...evidence },

    detection_confidence:
      confidenceValue === undefined
        ? 0.7
        : toNumber(confidenceValue, 0.7),

    hint,
    description: descriptionParts.join(" | "),
  });
}

// ---------- Batch conversion ----------

// format:
//   "shared"  = already in the shared alert format
//   "wazuh"   = raw Wazuh alerts
//   "network" = raw Member 1 network alerts
function convertAll(rawList, format) {
  if (!Array.isArray(rawList)) {
    throw new Error("Expected an array of alerts");
  }

  if (format === "wazuh") {
    return rawList.map(fromWazuhAlert);
  }

  if (format === "network") {
    return rawList.map(fromNetworkAlert);
  }

  return rawList;
}

module.exports = {
  fromWazuhAlert,
  fromNetworkAlert,
  convertAll,
  confidenceFromLevel,
};