'use strict';
/**
 * FILE: agents/deployAgentComponents.js
 * LANGUAGE: Node.js
 *
 * WHAT IT DOES
 * Prepares a test VM so Wazuh can detect attacks on it AND respond to them. In order:
 *   1. installs rsyslog + iptables and installs agents/rsyslog_idsprobe.conf, which sends our firewall log lines
 *      into /var/log/idsprobe.log;
 *   2. adds a firewall rule (iptables) that LOGS every new inbound TCP connection attempt with the tag "IDSPROBE: "
 *      (rate-limited so it cannot flood the disk). These lines are what the port-scan / DoS rules count;
 *   3. installs the response script active-response/ids-block-ip.js into Wazuh's active-response folder;
 *   4. adds agents/agent_ossec_snippet.xml to the agent's ossec.conf (tells the agent which logs to send);
 *   5. restarts the Wazuh agent.
 * Safe to run twice: each step checks whether it is already done.
 *
 * WHERE TO RUN: on each test VM, after installAgent.js.
 * HOW:          cd member2-wazuh-response && sudo node agents/deployAgentComponents.js
 * REQUIRES:     Node.js installed at /usr/bin/node (the response script starts with #!/usr/bin/node).
 */
const fs = require('fs');
const path = require('path');
const { execSync, execFileSync } = require('child_process');

if (typeof process.getuid === 'function' && process.getuid() !== 0) {
  console.error('Please run with sudo:  sudo node agents/deployAgentComponents.js');
  process.exit(1);
}

const ROOT = path.join(__dirname, '..');                 // the member2-wazuh-response folder
const OSSEC = '/var/ossec';                              // Wazuh install folder on the agent
const MARKER = 'IDS PROJECT AGENT CONFIG';               // text inside our XML snippet, used to detect "already added"

/** Prints and runs a shell command with live output; stops the script if it fails. */
function run(cmd) {
  console.log('$ ' + cmd);
  execSync(cmd, { stdio: 'inherit', shell: '/bin/bash' });
}

/** Runs a command quietly and returns true if it succeeded (used to test "does this already exist?"). */
function succeeds(cmd) {
  try { execSync(cmd, { stdio: 'ignore', shell: '/bin/bash' }); return true; } catch (e) { return false; }
}

// ---- 1. rsyslog ------------------------------------------------------------------------------------
console.log('\n[1/5] rsyslog: separate log file for firewall probe lines');
run('apt-get install -y rsyslog iptables');
fs.copyFileSync(path.join(ROOT, 'agents', 'rsyslog_idsprobe.conf'), '/etc/rsyslog.d/10-idsprobe.conf');
fs.closeSync(fs.openSync('/var/log/idsprobe.log', 'a'));   // create the file if missing (like "touch")
fs.chmodSync('/var/log/idsprobe.log', 0o640);
run('systemctl enable --now rsyslog && systemctl restart rsyslog');

// ---- 2. firewall logging rule ------------------------------------------------------------------------
console.log('\n[2/5] iptables: log every new inbound TCP connection attempt');
// A small chain called IDSPROBE whose only job is to write a (rate-limited) log line.
if (!succeeds('iptables -L IDSPROBE -n')) run('iptables -N IDSPROBE');
run('iptables -F IDSPROBE');
run('iptables -A IDSPROBE -m limit --limit 300/second --limit-burst 600 -j LOG --log-prefix "IDSPROBE: " --log-level 4');
// Send every inbound SYN packet (= start of a TCP connection) through that chain, once only.
if (!succeeds('iptables -C INPUT -p tcp --syn -j IDSPROBE')) run('iptables -I INPUT 1 -p tcp --syn -j IDSPROBE');

// ---- 3. response script ------------------------------------------------------------------------------
console.log('\n[3/5] install the active-response script');
if (!fs.existsSync('/usr/bin/node')) {
  console.warn('WARNING: /usr/bin/node not found. The response script needs it. Install Node.js (see README), or run:');
  console.warn('         sudo ln -s "$(which node)" /usr/bin/node');
}
const arTarget = path.join(OSSEC, 'active-response', 'bin', 'ids-block-ip.js');
fs.copyFileSync(path.join(ROOT, 'active-response', 'ids-block-ip.js'), arTarget);
execFileSync('chown', ['root:wazuh', arTarget]);
fs.chmodSync(arTarget, 0o750); // executable by root and the wazuh group only
console.log('Installed ' + arTarget);

// ---- 4. agent configuration --------------------------------------------------------------------------
console.log('\n[4/5] tell the agent which logs to send');
const confPath = path.join(OSSEC, 'etc', 'ossec.conf');
const conf = fs.readFileSync(confPath, 'utf8');
if (conf.includes(MARKER)) {
  console.log('Agent settings already present in ossec.conf - skipping.');
} else {
  fs.copyFileSync(confPath, confPath + '.bak.' + Date.now()); // backup first
  fs.appendFileSync(confPath, '\n' + fs.readFileSync(path.join(ROOT, 'agents', 'agent_ossec_snippet.xml'), 'utf8'));
  console.log('Agent settings added to ossec.conf (backup saved next to it).');
}

// ---- 5. restart --------------------------------------------------------------------------------------
console.log('\n[5/5] restart the Wazuh agent');
run('systemctl restart wazuh-agent');

console.log('\nDone. Probe log: /var/log/idsprobe.log   Response log: /var/ossec/logs/active-responses.log');
console.log('Test it: from the attacker VM run a port scan (see tests/attackSimulations.js).');
