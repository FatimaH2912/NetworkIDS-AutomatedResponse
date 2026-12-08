#!/usr/bin/env node
'use strict';
/**
 * FILE: integration/scripts/makeDemoData.js
 * LANGUAGE: Node.js
 *
 * WHAT IT DOES
 * Creates DUMMY network-sensor alerts (Member 1's side) that line up in time and IP address with Member 2's
 * simulated Wazuh alerts, so the demo shows all three situations the proposal wants to compare:
 *     192.168.56.30  port scan        seen by BOTH network and Wazuh  -> one correlated ("hybrid") incident
 *     192.168.56.31  SSH brute force  seen by BOTH
 *     192.168.56.32  DoS-like flood   seen by BOTH
 *     192.168.56.33  suspicious       seen by Wazuh ONLY (network sensor did not flag it)
 *     192.168.56.40  brute force      seen by the NETWORK sensor ONLY (invented: Wazuh did not see it)
 * It reads the Wazuh side from member2-wazuh-response/output/simulated/wazuh_alerts.jsonl
 * (create it first with:  cd member2-wazuh-response && npm run simulate).
 *
 * The output uses exactly the format Member 1's runDetectors.js writes (see member1 sample_network_alerts.jsonl)
 * and is marked "simulated": true inside evidence. It is NOT a real detection; call it a simulation in the report.
 *
 * HOW TO RUN:  node integration/scripts/makeDemoData.js          -> integration/demo/demo_network_alerts.jsonl
 */
const fs = require('fs');
const path = require('path');
const { PATHS, readJsonl, say } = require('./common');

/** Time as "2026-12-06T10:15:30Z", moved by `seconds`. */
const shift = (iso, seconds) => new Date(Date.parse(iso) + seconds * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');

function makeDemoNetworkAlerts(wazuhAlerts) {
  const out = [];
  let n = 0;
  const add = (src, rawType, ruleId, timestamp, evidence, target) => {
    n += 1;
    out.push({
      alert_id: 'NET-D' + String(n).padStart(3, '0'),
      source: 'network',
      source_ip: src,
      target: target || '192.168.56.20',
      rule_id: ruleId,
      raw_type: rawType,
      confidence: 0.95,                       // optional field Member 3 reads; high because the sensor saw the packets itself
      evidence: Object.assign({ protocol: 'TCP', pcap_file: 'evidence_demo_' + String(n).padStart(3, '0') + '.pcap', simulated: true }, evidence),
      timestamp,
    });
  };

  // For each Wazuh detection of a scan / brute force / flood, the network sensor "saw" the same thing a few
  // seconds EARLIER (the wire is seen before the host log is written).
  const first = (ip, type) => wazuhAlerts.find((a) => a.source_ip === ip && a.raw_type === type);
  const scan = first('192.168.56.30', 'port_scan');
  if (scan) add('192.168.56.30', 'port_scan', 'NET-PORTSCAN', shift(scan.timestamp, -3), { distinct_ports: 60, connection_count: 60, window_seconds: 6, packet_count: 120, bytes: 7200 });
  const brute = first('192.168.56.31', 'brute_force');
  if (brute) add('192.168.56.31', 'brute_force', 'NET-BRUTEFORCE', shift(brute.timestamp, -4), { connection_count: 400, failed_attempts: 380, window_seconds: 60, dstport: 22, packet_count: 4000, bytes: 480000 });
  const flood = first('192.168.56.32', 'high_volume');
  if (flood) add('192.168.56.32', 'high_volume', 'NET-DOS', shift(flood.timestamp, -2), { packets_per_second: 50000, duration_seconds: 6, window_seconds: 6, connection_count: 300000, packet_count: 300000, bytes: 18000000, dstport: 80 });

  // Network-only example: the sensor flags an SSH brute force that Wazuh did not report.
  const lastTime = wazuhAlerts.map((a) => a.timestamp).sort().pop();
  if (lastTime) add('192.168.56.40', 'brute_force', 'NET-BRUTEFORCE', shift(lastTime, 20), { connection_count: 24, window_seconds: 30, dstport: 22, bytes: 3000 });

  return out.sort((a, b) => a.timestamp.localeCompare(b.timestamp));
}

function main() {
  if (!fs.existsSync(PATHS.m2Sim)) {
    console.error('Member 2 simulated alerts not found. Run first:  cd member2-wazuh-response && npm run simulate');
    process.exit(1);
  }
  const alerts = makeDemoNetworkAlerts(readJsonl(PATHS.m2Sim));
  fs.mkdirSync(path.dirname(PATHS.demoNetwork), { recursive: true });
  fs.writeFileSync(PATHS.demoNetwork, alerts.map((a) => JSON.stringify(a)).join('\n') + '\n');
  say.ok(alerts.length + ' dummy network alerts written to ' + path.relative(process.cwd(), PATHS.demoNetwork));
}

module.exports = { makeDemoNetworkAlerts };
if (require.main === module) main();
