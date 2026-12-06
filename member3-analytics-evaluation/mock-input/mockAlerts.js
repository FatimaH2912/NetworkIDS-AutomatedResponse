// mockAlerts.js
// PIECE 2: a fake alert maker so you can build and test BEFORE Members 1 and 2
// deliver real alerts.
//
// IMPORTANT: this is MADE-UP data. What the network sensor and Wazuh "see" for
// each attack below is an ASSUMPTION. Results on this data are only for testing
// your code. Final numbers in your report must come from REAL runs on the
// team's test systems.

const { createAlert } = require("./schema");

const T0 = Date.parse("2026-11-22T14:00:00Z");
const at = (seconds) => new Date(T0 + seconds * 1000).toISOString();
const range = (start, count) => Array.from({ length: count }, (_, i) => start + i);

// --- Building blocks: each returns a list of alerts ---

// Port scan seen by the network sensor: many different ports, tiny traffic.
function portScan(ip, { ports = 100, startSec = 0, target = "192.168.56.11", confidence = 0.85 } = {}) {
  return [
    createAlert({
      source: "network", src_ip: ip, timestamp: at(startSec),
      dst_ips: [target], dst_ports: range(1, ports),
      event_count: ports, bytes: ports * 60, packets: ports * 2,
      window_seconds: 30, detection_confidence: confidence,
      description: "Many ports probed from one source",
    }),
  ];
}

// Brute force: Wazuh sees failed logins, network sees repeated connections to port 22.
function bruteForce(ip, { attempts = 60, startSec = 0, target = "192.168.56.11", confidence = 0.9, wazuh = true, network = true } = {}) {
  const alerts = [];
  if (wazuh) {
    alerts.push(createAlert({
      source: "wazuh", src_ip: ip, timestamp: at(startSec + 5),
      dst_ips: [target], dst_ports: [22],
      event_count: attempts, failed_auths: attempts,
      window_seconds: 60, detection_confidence: confidence,
      description: "sshd: multiple failed logins",
    }));
  }
  if (network) {
    alerts.push(createAlert({
      source: "network", src_ip: ip, timestamp: at(startSec),
      dst_ips: [target], dst_ports: [22],
      event_count: attempts, bytes: attempts * 900, packets: attempts * 12,
      window_seconds: 60, detection_confidence: confidence - 0.1,
      description: "Repeated connections to SSH",
    }));
  }
  return alerts;
}

// High-volume flood: the network sensor sees a huge packet rate.
function flood(ip, { packetsPerSec = 5000, seconds = 30, startSec = 0, target = "192.168.56.11", targets = null, confidence = 0.9 } = {}) {
  const packets = packetsPerSec * seconds;
  return [
    createAlert({
      source: "network", src_ip: ip, timestamp: at(startSec),
      dst_ips: targets || [target], dst_ports: [80],
      event_count: packets, bytes: packets * 60, packets,
      window_seconds: seconds, detection_confidence: confidence,
      description: "Very high packet rate to one target",
    }),
  ];
}

// Suspicious activity: Wazuh sees an invalid username (not enough for brute force).
function suspicious(ip, { startSec = 0, target = "192.168.56.12", confidence = 0.6 } = {}) {
  return [
    createAlert({
      source: "wazuh", src_ip: ip, timestamp: at(startSec),
      dst_ips: [target], dst_ports: [22],
      event_count: 2, failed_auths: 2, window_seconds: 60,
      detection_confidence: confidence, hint: "suspicious",
      description: "sshd: login attempt with invalid user",
    }),
  ];
}

// Normal traffic: a few ports, modest traffic, one typo'd password.
function normal(ip, { startSec = 0, target = "192.168.56.11" } = {}) {
  return [
    createAlert({
      source: "network", src_ip: ip, timestamp: at(startSec),
      dst_ips: [target], dst_ports: [53, 80, 443],
      event_count: 40, bytes: 400000, packets: 600,
      window_seconds: 60, detection_confidence: 0.3,
      description: "Ordinary browsing",
    }),
    createAlert({
      source: "wazuh", src_ip: ip, timestamp: at(startSec + 10),
      dst_ips: [target], dst_ports: [22],
      event_count: 1, failed_auths: 1, window_seconds: 60,
      detection_confidence: 0.2,
      description: "One failed login (typo)",
    }),
  ];
}

// --- Labelled scenarios: each has the "right answer" (expected) ---
// expected is the ground truth: what a correct system should say.
function buildScenarios() {
  const scenarios = [];
  const add = (name, testCase, ip, expected, alerts) =>
    scenarios.push({ name, testCase, ip, expected, alerts });

  // Test case 1: normal traffic (should NOT raise incidents)
  add("Normal browsing A", 1, "192.168.56.101", "NORMAL", normal("192.168.56.101"));
  add("Normal browsing B", 1, "192.168.56.102", "NORMAL", normal("192.168.56.102", { startSec: 120 }));
  add("Normal browsing C", 1, "192.168.56.103", "NORMAL", normal("192.168.56.103", { startSec: 240 }));

  // Test case 2: port scans
  add("Port scan fast (100 ports)", 2, "192.168.56.50", "PORT_SCAN", portScan("192.168.56.50", { ports: 100 }));
  add("Port scan medium (25 ports)", 2, "192.168.56.51", "PORT_SCAN", portScan("192.168.56.51", { ports: 25 }));
  add("Port scan slow (8 ports)", 2, "192.168.56.52", "PORT_SCAN", portScan("192.168.56.52", { ports: 8 }));

  // Test case 3: brute force
  add("Brute force large (200)", 3, "192.168.56.60", "BRUTE_FORCE", bruteForce("192.168.56.60", { attempts: 200 }));
  add("Brute force small (8)", 3, "192.168.56.61", "BRUTE_FORCE", bruteForce("192.168.56.61", { attempts: 8 }));

  // Test case 4: high-volume
  add("Flood heavy (5000 pps)", 4, "192.168.56.70", "HIGH_VOLUME", flood("192.168.56.70", { packetsPerSec: 5000 }));
  add("Flood light (800 pps)", 4, "192.168.56.71", "HIGH_VOLUME", flood("192.168.56.71", { packetsPerSec: 800 }));

  // Extra: suspicious activity and a multi-stage attack (scan, then brute force)
  add("Suspicious invalid user", 0, "192.168.56.80", "SUSPICIOUS", suspicious("192.168.56.80"));
  add(
    "Scan then brute force (same IP)", 0, "192.168.56.90", "BRUTE_FORCE",
    [...portScan("192.168.56.90", { ports: 50 }), ...bruteForce("192.168.56.90", { attempts: 120, startSec: 90 })]
  );

  return scenarios;
}

module.exports = { portScan, bruteForce, flood, suspicious, normal, buildScenarios };