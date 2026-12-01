// schema.js
// PIECE 1: the shared alert format.
//
// Members 1 (network) and 2 (Wazuh) must send alerts in THIS shape.
// Agree on it with them in week 1. If they want to change a field, change it here
// and bump SCHEMA_VERSION so everyone knows.

const SCHEMA_VERSION = 1;

// An alert is a small record saying "I saw something from this IP".
//
// {
//   alert_id:             "net-0001"                 unique text id
//   schema_version:       1
//   timestamp:            "2026-11-22T14:03:11Z"     when it was seen (ISO text, UTC)
//   source:               "network" | "wazuh"        who produced this alert
//   src_ip:               "10.0.0.50"                the IP the activity came FROM
//   dst_ips:              ["10.0.0.11"]              machines that were targeted
//   dst_ports:            [22, 80]                   ports that were targeted
//   protocol:             "tcp"
//   event_count:          47                         how many events this alert covers
//   failed_auths:         0                          failed logins (mostly Wazuh)
//   bytes:                18230                      traffic size (mostly network)
//   packets:              310                        packet count (mostly network)
//   window_seconds:       60                         how many seconds this alert summarises
//   detection_confidence: 0.85                       0 to 1, how sure the detector is
//   hint:                 "" | "suspicious"          detector says "this looks odd"
//   description:          "free text"
// }

let counter = 0;

// Builds a complete alert. Anything you leave out gets a safe default.
function createAlert(fields) {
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
    event_count: fields.event_count || 0,
    failed_auths: fields.failed_auths || 0,
    bytes: fields.bytes || 0,
    packets: fields.packets || 0,
    window_seconds: fields.window_seconds || 60,
    detection_confidence:
      fields.detection_confidence === undefined ? 0.8 : fields.detection_confidence,
    hint: fields.hint || "",
    description: fields.description || "",
  };
}

// Checks an alert and returns a list of problems. Empty list = alert is fine.
// Use this at the API entrance so bad data never reaches the classifier.
function validateAlert(a) {
  const problems = [];
  if (!a || typeof a !== "object") return ["alert is not an object"];

  if (!a.src_ip || typeof a.src_ip !== "string") problems.push("src_ip is missing");
  if (!["network", "wazuh"].includes(a.source))
    problems.push('source must be "network" or "wazuh"');
  if (!a.timestamp || Number.isNaN(Date.parse(a.timestamp)))
    problems.push("timestamp is missing or not a valid date");
  if (!Array.isArray(a.dst_ips)) problems.push("dst_ips must be a list");
  if (!Array.isArray(a.dst_ports)) problems.push("dst_ports must be a list");

  const c = a.detection_confidence;
  if (typeof c !== "number" || c < 0 || c > 1)
    problems.push("detection_confidence must be a number from 0 to 1");

  for (const f of ["event_count", "failed_auths", "bytes", "packets"]) {
    if (typeof a[f] !== "number" || a[f] < 0) problems.push(`${f} must be a number >= 0`);
  }
  return problems;
}

module.exports = { SCHEMA_VERSION, createAlert, validateAlert };
