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


// ---------- Shared group format (Members 1 and 2) ----------
// Members 1 and 2 both emit: source_ip, target, raw_type, evidence (+ timestamp,
// rule_id, confidence/severity). Field names inside `evidence` are ALIASED below
// because I could not see their real samples. Edit the lists to match them.

const EVIDENCE_ALIASES = {
  connections: ["connection_count", "connections", "attempt_count", "attempts", "event_count", "count"],
  failed: ["failed_auths", "failed_attempts", "failed_logins", "attempt_count", "attempts"],
  packets: ["packet_count", "packets", "total_packets"],
  bytes: ["bytes", "total_bytes"],
  ports: ["dst_ports", "ports", "target_ports"],
  port: ["dstport", "dst_port", "port"],
  window: ["window_seconds", "duration_seconds", "window", "duration"],
};

function fromEvidence(evidence, name) {
  return firstDefined(...EVIDENCE_ALIASES[name].map((k) => evidence[k]));
}

// Splits "10.0.0.11:22", "10.0.0.11", or a list into { ips, ports }.
function parseTarget(target) {
  const items = Array.isArray(target) ? target : target ? [target] : [];
  const ips = [];
  const ports = [];
  for (const t of items) {
    const [ip, port] = String(t).split(":");
    if (ip) ips.push(ip);
    if (port && Number.isInteger(Number(port))) ports.push(Number(port));
  }
  return { ips, ports };
}

function inferSource(raw, evidence) {
  const s = String(raw.source || raw.detection_source || raw.origin || "").toLowerCase();
  if (s === "wazuh" || s === "network") return s;
  if (evidence.agent || evidence.wazuh_groups || String(raw.rule_id || "").match(/^\d+$/)) return "wazuh";
  return "network";
}

function fromSharedAlert(raw) {
  if (!raw || typeof raw !== "object") throw new Error("Alert must be an object");
  const evidence = raw.evidence && typeof raw.evidence === "object" ? raw.evidence : {};
  const source = inferSource(raw, evidence);
  const rawType = String(raw.raw_type || raw.type || "");
  const typeLc = rawType.toLowerCase();

  const { ips, ports: targetPorts } = parseTarget(raw.target ?? raw.dst_ips ?? raw.dst_ip);
  const evPorts = fromEvidence(evidence, "ports");
  const evPort = fromEvidence(evidence, "port");
  let portValues = Array.isArray(evPorts) ? evPorts : evPorts !== undefined ? [evPorts] : evPort !== undefined ? [evPort] : targetPorts;
  if (portValues.length === 0 && source === "wazuh" && typeLc.includes("brute")) portValues = [22];
  const dstPorts = portValues.map((p) => toNumber(p, NaN)).filter((p) => Number.isInteger(p) && p >= 0 && p <= 65535);

  const distinctPorts = toNumber(firstDefined(evidence.distinct_ports, raw.distinct_ports), dstPorts.length);
  const packetCount = toNumber(fromEvidence(evidence, "packets"), 0);
  // No connection count? Port scans report distinct_ports; floods report packets
  // (the same choice mockAlerts.js makes for floods).
  const fallbackEvents = typeLc.includes("volume") || typeLc.includes("dos") ? packetCount : distinctPorts;
  const eventCount = toNumber(fromEvidence(evidence, "connections"), Math.max(1, fallbackEvents));
  let failedAuths = toNumber(fromEvidence(evidence, "failed"), NaN);
  if (!Number.isFinite(failedAuths)) {
    failedAuths = source === "wazuh" && typeLc.includes("brute") ? eventCount : 0;
  }

  const conf = firstDefined(raw.detection_confidence, raw.confidence);
  const confidence = conf === undefined ? 0.7 : Math.max(0, Math.min(1, toNumber(conf, 0.7)));

  return createAlert({
    alert_id: raw.alert_id || raw.id,
    source,
    src_ip: raw.source_ip || raw.src_ip,
    timestamp: normalizeTimestamp(raw.timestamp || raw.detected_at),
    dst_ips: ips,
    dst_ports: dstPorts,
    protocol: String(evidence.protocol || raw.protocol || "tcp").toLowerCase(),
    event_count: eventCount,
    failed_auths: failedAuths,
    bytes: toNumber(fromEvidence(evidence, "bytes"), 0),
    packets: toNumber(fromEvidence(evidence, "packets"), 0),
    window_seconds: toNumber(fromEvidence(evidence, "window"), 60),
    distinct_ports: distinctPorts,
    rule_id: String(raw.rule_id || ""),
    raw_type: rawType,
    evidence: { ...evidence },
    detection_confidence: confidence,
    hint: typeLc.includes("suspicious") ? "suspicious" : raw.hint || "",
    description: [raw.description, raw.rule_id ? `Rule: ${raw.rule_id}` : "", rawType ? `Type: ${rawType}` : ""].filter(Boolean).join(" | "),
  });
}

// Guess the format of one raw alert.
function detectFormat(raw) {
  if (raw && raw.source_ip !== undefined) return "group";
  if (raw && raw.rule && (raw.agent || raw.data)) return "wazuh";
  if (raw && raw.schema_version !== undefined && raw.src_ip) return "shared";
  return "network";
}

// ---------- Batch conversion ----------
// format:
//   "auto"    = detect each alert (default). Members 1 and 2 use the group format.
//   "group"   = Members 1 and 2 shared group format (source_ip, target, raw_type, evidence)
//   "wazuh"   = truly raw Wazuh alerts.json entries (only if Member 2 sends them unconverted)
//   "network" = legacy flat network alerts
//   "shared"  = already in this schema (src_ip, dst_ips ...)
function convertOne(raw, format = "auto") {
  const f = format === "auto" ? detectFormat(raw) : format;
  if (f === "group") return fromSharedAlert(raw);
  if (f === "wazuh") return fromWazuhAlert(raw);
  if (f === "network") return fromNetworkAlert(raw);
  return raw;
}

function convertAll(rawList, format = "auto") {
  if (!Array.isArray(rawList)) throw new Error("Expected an array of alerts");
  return rawList.map((r) => convertOne(r, format));
}

module.exports = {
  fromWazuhAlert,
  fromNetworkAlert,
  fromSharedAlert,
  detectFormat,
  convertOne,
  convertAll,
  confidenceFromLevel,
};