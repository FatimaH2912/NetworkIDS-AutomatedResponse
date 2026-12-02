// schema.js
// Shared alert format for network and Wazuh alerts.

const SCHEMA_VERSION = 1;

let counter = 0;

function createAlert(fields = {}) {
  counter += 1;

  return {
    alert_id: fields.alert_id || `alert-${String(counter).padStart(5, "0")}`,
    schema_version: SCHEMA_VERSION,
    timestamp: fields.timestamp || new Date().toISOString(),
    source: fields.source || "network",
    src_ip: fields.src_ip,
    dst_ips: fields.dst_ips || [],
    dst_ports: fields.dst_ports || [],
    protocol: fields.protocol || "tcp",

    event_count: fields.event_count ?? 0,
    failed_auths: fields.failed_auths ?? 0,
    bytes: fields.bytes ?? 0,
    packets: fields.packets ?? 0,
    window_seconds: fields.window_seconds ?? 60,

    // Additional network detection information.
    distinct_ports: fields.distinct_ports ?? 0,
    rule_id: fields.rule_id || "",
    raw_type: fields.raw_type || "",
    evidence: fields.evidence || {},

    detection_confidence:
      fields.detection_confidence === undefined
        ? 0.8
        : fields.detection_confidence,

    hint: fields.hint || "",
    description: fields.description || "",
  };
}

function validateAlert(a) {
  const problems = [];

  if (!a || typeof a !== "object") {
    return ["alert is not an object"];
  }

  if (!a.src_ip || typeof a.src_ip !== "string") {
    problems.push("src_ip is missing");
  }

  if (!["network", "wazuh"].includes(a.source)) {
    problems.push('source must be "network" or "wazuh"');
  }

  if (!a.timestamp || Number.isNaN(Date.parse(a.timestamp))) {
    problems.push("timestamp is missing or not a valid date");
  }

  if (!Array.isArray(a.dst_ips)) {
    problems.push("dst_ips must be a list");
  }

  if (!Array.isArray(a.dst_ports)) {
    problems.push("dst_ports must be a list");
  }

  const c = a.detection_confidence;

  if (typeof c !== "number" || !Number.isFinite(c) || c < 0 || c > 1) {
    problems.push("detection_confidence must be a number from 0 to 1");
  }

  for (const field of [
    "event_count",
    "failed_auths",
    "bytes",
    "packets",
    "distinct_ports",
    "window_seconds",
  ]) {
    if (
      typeof a[field] !== "number" ||
      !Number.isFinite(a[field]) ||
      a[field] < 0
    ) {
      problems.push(`${field} must be a number >= 0`);
    }
  }

  if (
    a.evidence === null ||
    typeof a.evidence !== "object" ||
    Array.isArray(a.evidence)
  ) {
    problems.push("evidence must be an object");
  }

  return problems;
}

module.exports = {
  SCHEMA_VERSION,
  createAlert,
  validateAlert,
};