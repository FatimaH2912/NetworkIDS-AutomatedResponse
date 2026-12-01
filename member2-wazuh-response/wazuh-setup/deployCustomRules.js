#!/usr/bin/env node
'use strict';
/**
 * FILE: wazuh-setup/deployCustomRules.js
 * LANGUAGE: Node.js
 *
 * WHAT IT DOES
 * Puts this project's Wazuh configuration onto the Wazuh SERVER and activates it:
 *   1. copies decoders/ids_project_decoders.xml -> /var/ossec/etc/decoders/
 *   2. copies rules/ids_project_rules.xml       -> /var/ossec/etc/rules/
 *   3. appends active-response/manager_ossec_snippet.xml to /var/ossec/etc/ossec.conf (the automatic blocklist
 *      response), after saving a backup copy of ossec.conf. Safe to run twice: it will not add it twice.
 *   4. asks Wazuh to check the configuration for mistakes, then restarts the Wazuh manager.
 *
 * WHERE TO RUN: on the "wazuh-server" VM, after installWazuhServer.js.
 * HOW:          cd wazuh-response && sudo node wazuh-setup/deployCustomRules.js
 */
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

if (typeof process.getuid === 'function' && process.getuid() !== 0) {
  console.error('Please run with sudo:  sudo node wazuh-setup/deployCustomRules.js');
  process.exit(1);
}

const ROOT = path.join(__dirname, '..');   // the wazuh-response folder
const OSSEC = '/var/ossec';                // where Wazuh is installed
const MARKER = 'IDS PROJECT ACTIVE RESPONSE'; // text inside our XML snippet, used to detect "already added"

/** Copies a config file into Wazuh's folders and gives it the owner/permissions Wazuh expects. */
function install(source, destination) {
  fs.copyFileSync(source, destination);
  execFileSync('chown', ['wazuh:wazuh', destination]);
  fs.chmodSync(destination, 0o660);
  console.log('Installed ' + destination);
}

// 1 + 2: decoders and rules
install(path.join(ROOT, 'decoders', 'ids_project_decoders.xml'), path.join(OSSEC, 'etc', 'decoders', 'ids_project_decoders.xml'));
install(path.join(ROOT, 'rules', 'ids_project_rules.xml'), path.join(OSSEC, 'etc', 'rules', 'ids_project_rules.xml'));

// 3: active-response settings
const confPath = path.join(OSSEC, 'etc', 'ossec.conf');
const conf = fs.readFileSync(confPath, 'utf8');
if (conf.includes(MARKER)) {
  console.log('Active response settings already present in ossec.conf - skipping.');
} else {
  fs.copyFileSync(confPath, confPath + '.bak.' + Date.now()); // backup first
  const snippet = fs.readFileSync(path.join(ROOT, 'active-response', 'manager_ossec_snippet.xml'), 'utf8');
  fs.appendFileSync(confPath, '\n' + snippet);
  console.log('Active response settings added to ossec.conf (backup saved next to it).');
}

// 4: validate, then restart. If validation fails, execFileSync throws and the manager is NOT restarted.
console.log('\nChecking the configuration ...');
execFileSync(path.join(OSSEC, 'bin', 'wazuh-analysisd'), ['-t'], { stdio: 'inherit' });
console.log('Restarting the Wazuh manager ...');
execFileSync('systemctl', ['restart', 'wazuh-manager'], { stdio: 'inherit' });
console.log('\nDone. Custom decoders, rules and active response are now live.');
console.log('Next: install the agent on the test VM:  sudo MANAGER_IP=<server-ip> node agents/installAgent.js');
