'use strict';
/**
 * FILE: agents/installAgent.js
 * LANGUAGE: Node.js
 *
 * WHAT IT DOES
 * Installs the Wazuh AGENT on a test VM (Ubuntu/Debian) and enrols it with the Wazuh server, so the test VM
 * starts sending its logs to the server. It adds Wazuh's official software repository, installs the
 * "wazuh-agent" package, then starts it.
 *
 * WHERE TO RUN: on each test VM (e.g. "victim-01").
 * HOW:          sudo MANAGER_IP=192.168.56.10 AGENT_NAME=victim-01 node agents/installAgent.js
 *                 MANAGER_IP  (required) the Wazuh server's IP address
 *                 AGENT_NAME  (optional) the name shown in the dashboard; defaults to the VM's hostname
 * CHECK:        in the Wazuh dashboard, Agents -> the VM should show as "Active".
 * NEXT STEP:    sudo node agents/deployAgentComponents.js
 */
const fs = require('fs');
const os = require('os');
const { execSync } = require('child_process');

if (typeof process.getuid === 'function' && process.getuid() !== 0) {
  console.error('Please run with sudo (keep the variables):  sudo MANAGER_IP=<server-ip> node agents/installAgent.js');
  process.exit(1);
}
const MANAGER_IP = process.env.MANAGER_IP;
if (!MANAGER_IP) {
  console.error('MANAGER_IP is required, e.g.  sudo MANAGER_IP=192.168.56.10 node agents/installAgent.js');
  process.exit(1);
}
const AGENT_NAME = process.env.AGENT_NAME || os.hostname();

/** Prints a shell command, then runs it with live output; stops the script if it fails. */
function run(cmd, env) {
  console.log('\n$ ' + cmd);
  execSync('set -o pipefail; ' + cmd, { stdio: 'inherit', shell: '/bin/bash', env: Object.assign({}, process.env, env || {}) });
}

// 1) Tools needed to add the repository.
run('apt-get update -y && apt-get install -y curl gnupg apt-transport-https lsb-release');

// 2) Trust Wazuh's signing key and add Wazuh's package repository.
run('curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && chmod 644 /usr/share/keyrings/wazuh.gpg');
fs.writeFileSync('/etc/apt/sources.list.d/wazuh.list',
  'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main\n');
run('apt-get update -y');

// 3) Install the agent. WAZUH_MANAGER / WAZUH_AGENT_NAME tell the installer where to report and what to call itself.
run('apt-get install -y wazuh-agent', { WAZUH_MANAGER: MANAGER_IP, WAZUH_AGENT_NAME: AGENT_NAME });

// 4) Start it now and on every boot.
run('systemctl daemon-reload && systemctl enable --now wazuh-agent');

console.log('\nAgent "' + AGENT_NAME + '" installed and pointed at ' + MANAGER_IP + '.');
console.log('Check on the server with:  sudo /var/ossec/bin/agent_control -l');
console.log('Next step: sudo node agents/deployAgentComponents.js');
