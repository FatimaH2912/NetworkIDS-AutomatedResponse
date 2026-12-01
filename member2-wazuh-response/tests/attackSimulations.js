'use strict';
/**
 * FILE: tests/attackSimulations.js
 * LANGUAGE: Node.js
 *
 * WHAT IT DOES
 * Generates the CONTROLLED test attacks from the proposal's testing plan (test cases 2, 3 and 4), so you can
 * trigger Wazuh's rules on demand. It uses standard security tools that must be installed on the attacker VM:
 *   nmap (port scan), hydra (SSH brute force), hping3 (high-volume SYN traffic).
 *   Install them with:  sudo apt-get install -y nmap hydra hping3
 *
 * WHERE TO RUN: on the "attacker" VM, against YOUR OWN victim VM only (proposal section 32: never attack
 *               systems you are not authorised to test). The script refuses any target outside the private
 *               lab address ranges.
 * HOW:          TARGET=192.168.56.20 node tests/attackSimulations.js portscan
 *               TARGET=192.168.56.20 node tests/attackSimulations.js bruteforce     (first: sudo adduser testuser on the victim)
 *               TARGET=192.168.56.20 node tests/attackSimulations.js dos            (needs sudo)
 *               TARGET=192.168.56.20 node tests/attackSimulations.js suspicious
 *               TARGET=192.168.56.20 node tests/attackSimulations.js all
 * AFTERWARDS:   look for alerts in the Wazuh dashboard and in output/wazuh_alerts.jsonl.
 */
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const target = process.env.TARGET;
const kind = process.argv[2];

// ---- safety: refuse anything that is not a private lab address --------------------------------------
const privateRanges = [/^10\./, /^192\.168\./, /^172\.(1[6-9]|2\d|3[01])\./];
if (!target || !net.isIPv4(target) || !privateRanges.some((r) => r.test(target))) {
  console.error('Set TARGET to your victim VM\'s private IP, e.g.  TARGET=192.168.56.20 node tests/attackSimulations.js portscan');
  process.exit(1);
}

/** Prints and runs an external tool, showing its output live. */
function runTool(cmd, args) {
  console.log('\n$ ' + cmd + ' ' + args.join(' '));
  const r = spawnSync(cmd, args, { stdio: 'inherit' });
  if (r.error) console.error('Could not run "' + cmd + '". Is it installed? (sudo apt-get install -y nmap hydra hping3)');
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Test case 2: PORT SCAN - quickly probes ports 1-200 (triggers rule 100110). */
function portscan() {
  runTool('nmap', ['-sS', '-p', '1-200', '-T4', target]);
}

/** Test case 3: BRUTE FORCE - tries 8 wrong passwords against SSH for user "testuser" (triggers rule 100120). */
function bruteforce() {
  const list = path.join(os.tmpdir(), 'ids-passwords.txt');
  fs.writeFileSync(list, ['password', '123456', 'admin', 'qwerty', 'letmein', 'root', 'toor', 'test'].join('\n') + '\n');
  runTool('hydra', ['-l', 'testuser', '-P', list, '-t', '4', 'ssh://' + target]);
}

/** Test case 4: HIGH VOLUME - 15 seconds of rapid SYN packets to port 80 (triggers rule 100130). */
function dos() {
  runTool('timeout', ['15', 'hping3', '-S', '-p', '80', '--faster', target]);
}

/** SUSPICIOUS CONNECTIONS - 8 connections to SSH, one per second, pure Node.js (triggers rule 100140). */
async function suspicious() {
  console.log('\nOpening 8 connections to ' + target + ':22, one per second ...');
  for (let i = 1; i <= 8; i++) {
    await new Promise((resolve) => {
      const s = net.connect({ host: target, port: 22, timeout: 1000 }, () => { s.destroy(); resolve(); });
      s.on('error', resolve);
      s.on('timeout', () => { s.destroy(); resolve(); });
    });
    await sleep(1000);
  }
}

(async () => {
  if (kind === 'portscan') portscan();
  else if (kind === 'bruteforce') bruteforce();
  else if (kind === 'dos') dos();
  else if (kind === 'suspicious') await suspicious();
  else if (kind === 'all') { portscan(); bruteforce(); dos(); await suspicious(); }
  else { console.error('Usage: TARGET=<ip> node tests/attackSimulations.js portscan|bruteforce|dos|suspicious|all'); process.exit(1); }
  console.log('\nDone. Check the Wazuh dashboard and output/wazuh_alerts.jsonl.');
})();
