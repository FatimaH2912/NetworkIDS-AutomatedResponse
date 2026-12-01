'use strict';
/**
 * FILE: active-response/ids-block-ip.js
 * LANGUAGE: Node.js (no extra packages needed)
 *
 * WHAT IT DOES
 * This is the Wazuh "Active Response" script: the part that really BLOCKS an attacker.
 * It runs on the TEST VM (the Wazuh agent), as root, and is installed to
 *      /var/ossec/active-response/bin/ids-block-ip.js    (done by agents/deployAgentComponents.js)
 *
 * HOW WAZUH USES IT
 * When a rule listed in active-response/manager_ossec_snippet.xml fires, Wazuh starts this script and sends
 * ONE line of JSON on standard input, for example:
 *   { "command": "add", "parameters": { "extra_args": [], "alert": { "data": { "srcip": "192.168.56.30" } } } }
 *   command "add"    -> add a firewall rule that DROPS all traffic from that IP (temporary block)
 *   command "delete" -> remove that firewall rule (Wazuh sends this itself when the 600 s timeout ends;
 *                       blocklist/blocklistManager.js can also send it to unblock early)
 *
 * SAFETY MEASURES
 *   - only IPs inside the private test networks below can be blocked
 *   - 127.0.0.1 and the Wazuh server's IP are never blocked (the server IP is read from this VM's ossec.conf)
 *   - every action is written to /var/ossec/logs/active-responses.log (this is the response audit trail)
 */
const fs = require('fs');
const net = require('net');
const readline = require('readline');
const { execFileSync } = require('child_process');

// ---- settings --------------------------------------------------------------------------------------
// Log file (the environment variable lets the tests write somewhere harmless instead).
const LOG_FILE = process.env.IDS_AR_LOG || '/var/ossec/logs/active-responses.log';
// This VM's Wazuh agent config; we read the manager's IP from it so we never block the Wazuh server.
const OSSEC_CONF = process.env.IDS_OSSEC_CONF || '/var/ossec/etc/ossec.conf';
// Only these ranges may ever be blocked (private lab networks).
const TEST_NETS = ['192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12'];

// ---- IP helpers ------------------------------------------------------------------------------------
/** "192.168.1.5" -> one number, so it can be compared with a network range. */
function ipToInt(ip) {
  return ip.split('.').reduce((acc, octet) => (acc * 256) + Number(octet), 0);
}

/** True if the IPv4 address is inside a CIDR range such as "192.168.0.0/16". */
function inCidr(ip, cidr) {
  const parts = cidr.split('/');
  const bits = Number(parts[1]);
  const mask = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0;
  return ((ipToInt(ip) & mask) >>> 0) === ((ipToInt(parts[0]) & mask) >>> 0);
}

/** True if this is a valid IPv4 address inside one of the test networks. */
function isTestNetIp(ip) {
  return net.isIPv4(ip) && TEST_NETS.some((c) => inCidr(ip, c));
}

/** Reads the Wazuh server's address from <address>...</address> in ossec.conf (null if not found). */
function managerIp() {
  try {
    const m = fs.readFileSync(OSSEC_CONF, 'utf8').match(/<address>\s*([^<\s]+)\s*<\/address>/);
    return m ? m[1] : null;
  } catch (e) {
    return null;
  }
}

/** Appends one timestamped line to the response log. Logging problems must never stop the response. */
function log(msg) {
  const stamp = new Date().toISOString().replace('T', ' ').slice(0, 19);
  try { fs.appendFileSync(LOG_FILE, stamp + ' ids-block-ip: ' + msg + '\n'); } catch (e) { /* ignore */ }
}

// ---- firewall (iptables) ---------------------------------------------------------------------------
// Wrapped in an object so the tests can replace it with a fake and never touch a real firewall.
const realIptables = {
  // Is there already a DROP rule for this IP?  (iptables -C exits with an error if not)
  has: (ip) => {
    try { execFileSync('iptables', ['-C', 'INPUT', '-s', ip, '-j', 'DROP'], { stdio: 'ignore' }); return true; } catch (e) { return false; }
  },
  // Insert the DROP rule at the top of the INPUT chain.
  add: (ip) => execFileSync('iptables', ['-I', 'INPUT', '1', '-s', ip, '-j', 'DROP']),
  // Remove the DROP rule (ignore the error if it was already gone).
  del: (ip) => {
    try { execFileSync('iptables', ['-D', 'INPUT', '-s', ip, '-j', 'DROP'], { stdio: 'ignore' }); } catch (e) { /* already removed */ }
  },
};

/**
 * Handles ONE message from Wazuh. Returns 'blocked', 'unblocked', 'refused' or 'error'.
 * `deps` lets the tests pass in a fake firewall and a fake protected-IP list.
 */
function handle(msg, deps) {
  deps = deps || {};
  const ipt = deps.iptables || realIptables;
  const protectedIps = deps.protectedIps || ['127.0.0.1', managerIp()].filter(Boolean);

  // Work out the action and the attacker IP from the JSON Wazuh sent.
  const params = (msg && msg.parameters) || {};
  let action = (msg && msg.command) || '';
  if ((params.extra_args || []).indexOf('delete') !== -1) action = 'delete'; // early-unblock request
  const ip = ((params.alert || {}).data || {}).srcip || '';

  if (!action || !ip) { log('ERROR could not read action/srcip from input'); return 'error'; }

  if (action === 'add') {
    if (protectedIps.indexOf(ip) !== -1) { log('REFUSED ' + ip + ' is protected'); return 'refused'; }
    if (!isTestNetIp(ip)) { log('REFUSED ' + ip + ' is outside the test networks'); return 'refused'; }
    if (!ipt.has(ip)) ipt.add(ip); // do not add the same rule twice
    log('BLOCKED ' + ip + ' (temporary)');
    return 'blocked';
  }
  if (action === 'delete') {
    ipt.del(ip);
    log('UNBLOCKED ' + ip);
    return 'unblocked';
  }
  log('ERROR unknown action ' + action);
  return 'error';
}

/** Entry point when Wazuh starts the script: read the first line from stdin, handle it, exit. */
function main() {
  const rl = readline.createInterface({ input: process.stdin });
  rl.once('line', (line) => {
    let msg = null;
    try { msg = JSON.parse(line); } catch (e) { log('ERROR invalid JSON input'); }
    const result = msg ? handle(msg) : 'error';
    rl.close();
    process.exit(result === 'error' ? 1 : 0);
  });
}

module.exports = { handle, isTestNetIp, inCidr }; // exported for tests/member2.test.js
if (require.main === module) main();
