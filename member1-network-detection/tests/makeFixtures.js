'use strict';
/**
 * FILE: tests/makeFixtures.js
 * WHAT IT DOES: writes small FAKE CSV files in exactly the layout TShark produces, so the rules
 * can be tested without any real PCAP. Run:  node tests/makeFixtures.js
 * Fixtures: normal, portscan, bruteforce, dos, repeat (suspicious).
 */
const fs = require('fs');
const path = require('path');

const HEADER = 'frame.time_epoch,ip.src,ip.dst,tcp.srcport,tcp.dstport,udp.srcport,udp.dstport,ip.proto,frame.len,tcp.flags.syn,tcp.flags.ack';
const T0 = 1764669330.1;
const ATTACKER = '192.168.56.10';
const TARGET = '192.168.56.20';
const CLIENT = '192.168.56.5';

// one TCP packet row; syn/ack flags written as "1"/"0" (or "True"/"False" when words=true)
function tcp(t, src, dst, sp, dp, syn, ack, words) {
  const f = (b) => (words ? (b ? 'True' : 'False') : (b ? '1' : '0'));
  return [t.toFixed(6), src, dst, sp, dp, '', '', 6, 60, f(syn), f(ack)].join(',');
}
const icmp = (t, src, dst) => [t.toFixed(6), src, dst, '', '', '', '', 1, 98, '', ''].join(',');

function build() {
  const out = {};

  // NORMAL: a client browsing, one SSH login, some pings, plus replies. Should raise NO alerts.
  let rows = [];
  for (let i = 0; i < 6; i++) rows.push(tcp(T0 + i * 2, CLIENT, TARGET, 50000 + i, 443, 1, 0), tcp(T0 + i * 2 + 0.01, TARGET, CLIENT, 443, 50000 + i, 1, 1));
  rows.push(tcp(T0 + 3, CLIENT, TARGET, 51000, 22, 1, 0));
  for (let i = 0; i < 5; i++) rows.push(icmp(T0 + i, CLIENT, TARGET));
  for (let i = 0; i < 200; i++) rows.push(tcp(T0 + 5 + i * 0.05, CLIENT, TARGET, 50001, 443, 0, 1)); // normal data packets
  out.normal = rows;

  // PORT SCAN: attacker sends SYN to ports 1..100 in about 5 seconds, target answers with resets.
  rows = [];
  for (let p = 1; p <= 100; p++) {
    rows.push(tcp(T0 + p * 0.05, ATTACKER, TARGET, 40000, p, 1, 0));
    rows.push(tcp(T0 + p * 0.05 + 0.001, TARGET, ATTACKER, p, 40000, 0, 1));
  }
  out.portscan = rows;

  // BRUTE FORCE: 25 new SSH connections in 20 seconds (written with True/False flags on purpose).
  rows = [];
  for (let i = 0; i < 25; i++) rows.push(tcp(T0 + i * 0.8, ATTACKER, TARGET, 41000 + i, 22, 1, 0, true));
  out.bruteforce = rows;

  // DoS: 1500 packets per second for 7 seconds, all to port 80. Target replies are ignored via ignore_sources in the test.
  rows = [];
  for (let s = 0; s < 7; s++) for (let i = 0; i < 1500; i++) rows.push(tcp(T0 + s + i / 1500, ATTACKER, TARGET, 1024 + (i % 60000), 80, 1, 0));
  out.dos = rows;

  // SUSPICIOUS: 45 repeat connections to port 8080 in 45 seconds from another host.
  rows = [];
  for (let i = 0; i < 45; i++) rows.push(tcp(T0 + i, '192.168.56.33', TARGET, 42000 + i, 8080, 1, 0));
  out.repeat = rows;

  return out;
}

function writeFixtures(dir) {
  fs.mkdirSync(dir, { recursive: true });
  const files = {};
  for (const [name, rows] of Object.entries(build())) {
    files[name] = path.join(dir, name + '.csv');
    fs.writeFileSync(files[name], HEADER + '\n' + rows.join('\n') + '\n');
  }
  return files;
}

module.exports = { writeFixtures };
if (require.main === module) {
  const files = writeFixtures(path.join(__dirname, 'fixtures'));
  console.log('Wrote:\n' + Object.values(files).join('\n'));
}
