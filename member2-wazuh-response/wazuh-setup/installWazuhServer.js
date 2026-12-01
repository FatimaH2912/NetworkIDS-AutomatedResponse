'use strict';
/**
 * FILE: wazuh-setup/installWazuhServer.js
 * LANGUAGE: Node.js
 *
 * WHAT IT DOES
 * Installs the Wazuh SERVER (manager + indexer + dashboard, all in one) on the Wazuh VM by running
 * Wazuh's own official installer. We do not rewrite Wazuh; this script just downloads and runs it for you.
 *
 * WHERE TO RUN: on the "wazuh-server" VM (Ubuntu 22.04, 2+ CPU, 4+ GB RAM, internet access).
 * HOW:          sudo node wazuh-setup/installWazuhServer.js        (takes 10-20 minutes)
 * AFTERWARDS:   the admin password is printed at the end and also saved in /root/wazuh-install-output.txt.
 *               Open https://<server-ip> in a browser and log in as "admin".
 * NEXT STEP:    sudo node wazuh-setup/deployCustomRules.js
 */
const { execSync } = require('child_process');

// The installer needs root permission (that is why the command starts with "sudo").
if (typeof process.getuid === 'function' && process.getuid() !== 0) {
  console.error('Please run with sudo:  sudo node wazuh-setup/installWazuhServer.js');
  process.exit(1);
}

/** Prints a shell command, then runs it and shows its output live. Stops the script if the command fails. */
function run(cmd) {
  console.log('\n$ ' + cmd);
  // "pipefail" makes a failure in the installer count even though its output is piped to "tee".
  execSync('set -o pipefail; ' + cmd, { stdio: 'inherit', shell: '/bin/bash' });
}

// 1) Download Wazuh's official all-in-one installer ("4.x" always points to the latest 4.x release).
run('cd /tmp && curl -sO https://packages.wazuh.com/4.x/wazuh-install.sh');

// 2) Run it with -a ("all-in-one"), and keep a copy of everything it prints (including the admin password).
run('cd /tmp && bash ./wazuh-install.sh -a 2>&1 | tee /root/wazuh-install-output.txt');

console.log('\n==========================================================');
console.log('Wazuh server installed.');
console.log('Dashboard : https://<this-vm-ip>   (user: admin)');
console.log('Password  : see the end of the output above, or /root/wazuh-install-output.txt');
console.log('Ports the test VMs must reach on this VM: 1514/tcp and 1515/tcp.');
console.log('Next step : sudo node wazuh-setup/deployCustomRules.js');
console.log('==========================================================');
