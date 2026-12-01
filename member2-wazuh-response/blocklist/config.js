'use strict';
/**
 * FILE: blocklist/config.js
 * LANGUAGE: Node.js (JavaScript module)
 *
 * WHAT IT DOES
 * All settings for the blocklist manager in one place. Edit the values here; nothing else needs changing.
 * It is a .js file (not .json) so that every setting can be explained with a comment.
 */
module.exports = {
  // Only IPs inside these private ranges can ever be blocked (proposal: responses restricted to test systems).
  test_networks: ['192.168.0.0/16', '10.0.0.0/8', '172.16.0.0/12'],

  // IPs that must NEVER be blocked, even if they are inside a test network.
  // Add the Wazuh server's IP here, e.g. '192.168.56.10'.
  protected_ips: ['127.0.0.1'],

  // How long a manual block lasts, in seconds (600 = 10 minutes, same as the automatic Wazuh response).
  default_ttl_seconds: 600,

  // Wazuh agent IDs that a manual block is sent to when none is given.
  // Find yours with: sudo /var/ossec/bin/agent_control -l   (the victim VM is usually 001)
  default_agent_ids: ['001'],

  // How to talk to the Wazuh server's API (used only for MANUAL block / unblock).
  wazuh_api: {
    url: 'https://127.0.0.1:55000',      // run the tool on the Wazuh server, or use the server's IP
    user: 'wazuh-wui',                   // API user created by the Wazuh installer
    password_env: 'WAZUH_API_PASSWORD',  // the PASSWORD is read from this environment variable, never stored in code
    verify_tls: false,                   // the lab server uses a self-signed certificate
    ar_command: 'ids-block-ip',          // must match <command><name> in active-response/manager_ossec_snippet.xml
  },
};
