// config.js
// ALL the numbers you might want to change live here.
// Change a number here and re-run the demo; you never need to edit the logic.
// Every value is a STARTING POINT. Tune them using real data from the test VMs,
// then write down in your report why you chose the final values.

module.exports = {
  // Alerts from the same source IP that are closer together than this are
  // treated as ONE incident (this is also how network + Wazuh alerts get merged).
  windowMs: 5 * 60 * 1000, // 5 minutes

  // How many machines are in your test setup (used for "affected systems").
  totalSystems: 4,

  // ---- Classification thresholds ----
  thresholds: {
    portScanPorts: 10, // this many DIFFERENT ports from one IP = port scan
    bruteForceFailedAuths: 5, // this many failed logins = brute force
    bruteForceRepeatedConnections: 10, // network-only: this many connections to 1-2 login ports
    highVolumePacketsPerSec: 500, // packets per second at or above this = high-volume
  },

  // Ports that are login services (SSH, FTP, Telnet, RDP, VNC).
  authPorts: [21, 22, 23, 3389, 5900],

  // If two or more attack types match, the first one in this list wins.
  // (Document this choice in your report.)
  precedence: ["HIGH_VOLUME", "BRUTE_FORCE", "PORT_SCAN", "SUSPICIOUS"],

  // ---- Risk score ----
  // Base danger of each attack type, from 0 to 1.
  typeSeverity: {
    NORMAL: 0,
    PORT_SCAN: 0.4,
    SUSPICIOUS: 0.5,
    BRUTE_FORCE: 0.7,
    HIGH_VOLUME: 0.8,
  },

  // How important each factor is. These must add up to 1.0.
  weights: {
    type: 0.25,
    attempts: 0.2,
    systems: 0.15,
    ports: 0.1,
    volume: 0.15,
    frequency: 0.15,
  },

  // "Maximum" values. Anything at or above the cap counts as a full 1.0.
  caps: {
    attempts: 1000,
    ports: 100,
    bytes: 10000000, // 10 MB
    eventsPerMin: 120,
  },

  // Extra points added after the main formula.
  correlationBonus: 10, // BOTH network and Wazuh saw this source
  multiTypeBonus: 5, // the source matched 2+ attack types (multi-stage attack)

  // ---- Response (Test 6) ----
  // An incident at or above this score asks for a temporary block.
  blockThreshold: 81, // same as the backend's Critical cut-off
  blockMinutes: 60, // same as the backend // blocks are temporary
  // The proposal says response actions are ONLY allowed on designated test
  // systems. A block is only requested if EVERY targeted machine is in this
  // list. Replace these with your team's real test VM addresses.
  designatedTargets: ["192.168.56.20"], // victim-01 in the samples; ADD the other test VMs
  // Source IPs that must never be blocked (gateway, Wazuh manager, team PCs).
  neverBlock: ["192.168.56.1"], // ASSUMED gateway/host; add the Wazuh manager and team PCs

  // Score bands, highest first: [minimum score, name].
  bands: [
    [81, "Critical"], // matches the backend
    [50, "High"],
    [25, "Medium"],
    [0, "Low"],
  ],
};