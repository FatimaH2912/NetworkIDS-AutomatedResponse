'use strict';
/**
 * FILE: scripts/lib/synthTraffic.js
 * WHAT IT DOES: writes DUMMY packet tables (CSV in exactly the layout TShark produces, same as
 * member1-network-detection/tests/makeFixtures.js) for the same attacker IPs that Member 2's simulation uses,
 * so the network side and the Wazuh side describe the SAME attacks and can be correlated.
 * This is simulated data for the demo, not a capture. Real runs use real PCAPs (see README, "Real run").
 */
const fs = require('fs');
const path = require('path');

const HEADER = 'frame.time_epoch,ip.src,ip.dst,tcp.srcport,tcp.dstport,udp.srcport,udp.dstport,ip.proto,frame.len,tcp.flags.syn,tcp.flags.ack';
const row = (t, src, dst, sp, dp, syn, ack) => [t.toFixed(6), src, dst, sp, dp, '', '', 6, 60, syn ? 1 : 0, ack ? 1 : 0].join(',');

const SCENARIOS = {
  /** 100 different ports in 5 seconds */
  portscan: (t0, src, dst) => Array.from({ length: 100 }, (_, i) => row(t0 + i * 0.05, src, dst, 40000, i + 1, 1, 0)),
  /** 25 new SSH connections in 20 seconds */
  bruteforce: (t0, src, dst) => Array.from({ length: 25 }, (_, i) => row(t0 + i * 0.8, src, dst, 41000 + i, 22, 1, 0)),
  /** 1500 packets per second for 7 seconds */
  dos: (t0, src, dst) => Array.from({ length: 7 * 1500 }, (_, k) => row(t0 + Math.floor(k / 1500) + (k % 1500) / 1500, src, dst, 1024 + (k % 60000), 80, 1, 0)),
  /** 45 repeated connections to one service in 45 seconds */
  repeat: (t0, src, dst) => Array.from({ length: 45 }, (_, i) => row(t0 + i, src, dst, 42000 + i, 8080, 1, 0)),
  /** ordinary browsing, one SSH login, some data packets: must raise NO alert */
  normal: (t0, src, dst) => [
    ...Array.from({ length: 6 }, (_, i) => row(t0 + i * 2, src, dst, 50000 + i, 443, 1, 0)),
    row(t0 + 3, src, dst, 51000, 22, 1, 0),
    ...Array.from({ length: 200 }, (_, i) => row(t0 + 5 + i * 0.05, src, dst, 50001, 443, 0, 1)),
  ],
};

/** plan = [{ name, scenario, src, dst, start (epoch seconds) }] -> writes <dir>/<name>.csv, returns file paths. */
function writeCsvs(dir, plan) {
  fs.mkdirSync(dir, { recursive: true });
  return plan.map((p) => {
    const file = path.join(dir, p.name + '.csv');
    fs.writeFileSync(file, HEADER + '\n' + SCENARIOS[p.scenario](p.start, p.src, p.dst).join('\n') + '\n');
    return file;
  });
}

module.exports = { writeCsvs, SCENARIOS };
