// classifier.js
// PIECE 3: decide what kind of attack a group of alerts represents.
//
// Two steps:
//   1. summarize(alerts)  -> boil many alerts from ONE IP down to a few numbers
//   2. classify(summary)  -> compare those numbers to the thresholds in config.js

const defaultConfig = require("../config");

// Adds up the numbers of the alerts from one IP.
function summarize(alerts) {
  const ports = new Set();
  const targets = new Set();
  const sources = new Set();
  let suspicious = false;
  const rawTypes = new Set(); // what Members 1 and 2's own rules called it
  let confidence = 0;
  let distinctPorts = 0; // Member 1 may report a port COUNT without listing every port

  // We total the numbers PER SOURCE first, then take the biggest.
  // Why: if the network sensor AND Wazuh both report the same 50 login attempts,
  // adding them would count 100. Taking the max counts the real 50.
  const perSource = {}; // { network: {events, failed, bytes, packets}, wazuh: {...} }

  const times = alerts.map((a) => Date.parse(a.timestamp));
  const firstMs = Math.min(...times);
  const lastMs = Math.max(...times);
  let windowSeconds = 1;

  for (const a of alerts) {
    sources.add(a.source);
    a.dst_ports.forEach((p) => ports.add(p));
    a.dst_ips.forEach((ip) => targets.add(ip));
    if (a.hint === "suspicious") suspicious = true;
    if (a.raw_type) rawTypes.add(String(a.raw_type).toLowerCase());
    distinctPorts = Math.max(distinctPorts, a.distinct_ports || 0);
    confidence = Math.max(confidence, a.detection_confidence);
    windowSeconds = Math.max(windowSeconds, a.window_seconds);

    if (!perSource[a.source]) perSource[a.source] = { events: 0, failed: 0, bytes: 0, packets: 0 };
    perSource[a.source].events += a.event_count;
    perSource[a.source].failed += a.failed_auths;
    perSource[a.source].bytes += a.bytes;
    perSource[a.source].packets += a.packets;
  }

  const totals = Object.values(perSource);
  const max = (key) => Math.max(...totals.map((t) => t[key]));

  const events = max("events");
  const failedAuths = max("failed");
  const bytes = max("bytes");
  const packets = max("packets");

  // How long the activity lasted, in seconds (at least 1 to avoid dividing by zero).
  const durationSec = Math.max((lastMs - firstMs) / 1000 + windowSeconds, 1);

  return {
    src_ip: alerts[0].src_ip,
    sources: [...sources].sort(),
    first_seen: new Date(firstMs).toISOString(),
    last_seen: new Date(lastMs).toISOString(),
    durationSec,
    ports: [...ports].sort((a, b) => a - b),
    portCount: Math.max(ports.size, distinctPorts),
    targets: [...targets].sort(),
    events,
    failedAuths,
    attempts: Math.max(events, failedAuths), // "number of attempts" used in the score
    bytes,
    packets,
    packetsPerSec: packets / durationSec,
    eventsPerMin: events / (durationSec / 60),
    confidence,
    suspicious,
    rawTypes: [...rawTypes].sort(),
  };
}

// What Members 1 and 2 call each attack in their raw_type field.
const RAW_TYPE_MAP = {
  port_scan: "PORT_SCAN",
  brute_force: "BRUTE_FORCE",
  high_volume: "HIGH_VOLUME",
  suspicious_activity: "SUSPICIOUS",
};

// Decides the attack type. Returns the main type and every type that matched.
function classify(summary, cfg = defaultConfig) {
  const t = cfg.thresholds;
  const matched = [];

  // Does the activity only touch 1-2 login ports? (typical of password guessing)
  const onlyLoginPorts =
    summary.ports.length > 0 &&
    summary.ports.length <= 2 &&
    summary.ports.every((p) => cfg.authPorts.includes(p));

  if (summary.packetsPerSec >= t.highVolumePacketsPerSec) matched.push("HIGH_VOLUME");

  if (
    summary.failedAuths >= t.bruteForceFailedAuths ||
    (onlyLoginPorts && summary.events >= t.bruteForceRepeatedConnections)
  ) {
    matched.push("BRUTE_FORCE");
  }

  if (summary.portCount >= t.portScanPorts) matched.push("PORT_SCAN");

  if (summary.suspicious) matched.push("SUSPICIOUS");

  // The detectors (Member 1 rules, Member 2 Wazuh rules) already applied their own
  // thresholds before raising an alert, and Wazuh alerts carry no counts at all.
  // So a detector's raw_type counts as a match too.
  for (const rt of summary.rawTypes || []) {
    const type = RAW_TYPE_MAP[rt];
    if (type && !matched.includes(type)) matched.push(type);
  }

  // If several matched, the first one in the precedence list wins.
  const attackType = cfg.precedence.find((type) => matched.includes(type)) || "NORMAL";
  return { attackType, matched };
}

module.exports = { summarize, classify };