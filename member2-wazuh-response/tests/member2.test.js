'use strict';
/**
 * FILE: tests/member2.test.js
 * LANGUAGE: Node.js (uses Node's built-in test runner - nothing to install)
 *
 * WHAT IT DOES
 * Automatic checks (8 tests) proving Member 2's code behaves correctly WITHOUT needing any virtual machines.
 * It uses tests/sample_wazuh_alerts.json, six made-up Wazuh alerts:
 *   [0] port scan   [1] brute force   [2] DoS-like   [3] "IP blocked" event   [4] "IP unblocked" event
 *   [5] an unrelated built-in Wazuh alert that must be ignored
 *
 * HOW TO RUN (from the member2-wazuh-response folder):   node --test        (or: npm test)
 * Expected result: "pass 8, fail 0".
 *
 * These tests never touch a real firewall or real Wazuh: the block script is given a fake firewall,
 * and blocklist records are written to a temporary folder.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ingest = require('../ingestion/wazuhIngest');
const bl = require('../blocklist/blocklistManager');
const ar = require('../active-response/ids-block-ip');

// Load the six sample alerts (one JSON object per line).
const samples = fs.readFileSync(path.join(__dirname, 'sample_wazuh_alerts.json'), 'utf8')
  .split('\n').filter(Boolean).map((l) => JSON.parse(l));

// Gives each test its own empty record file in a temporary folder.
const tmpState = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ids-')), 'state.json');

// ---- ingestion: Wazuh alert -> shared alert format ---------------------------------------------------
test('port scan alert converts to the shared format', () => {
  const out = ingest.convert(samples[0]);
  assert.strictEqual(out.source, 'wazuh');
  assert.strictEqual(out.raw_type, 'port_scan');
  assert.strictEqual(out.source_ip, '192.168.56.30');
  assert.strictEqual(out.target, '192.168.56.20');
  assert.strictEqual(out.rule_id, 'WAZUH-100110');
  assert.strictEqual(out.timestamp, '2026-11-28T10:15:30Z'); // converted to UTC, no milliseconds
  // every field of the shared detection-alert contract must be present
  ['alert_id', 'source', 'source_ip', 'target', 'rule_id', 'raw_type', 'evidence', 'timestamp']
    .forEach((k) => assert.ok(k in out, 'missing field: ' + k));
});

test('brute force and high volume alerts convert', () => {
  assert.strictEqual(ingest.convert(samples[1]).raw_type, 'brute_force');
  assert.strictEqual(ingest.convert(samples[2]).raw_type, 'high_volume');
});

test('unrelated Wazuh alerts are ignored', () => {
  assert.strictEqual(ingest.convert(samples[5]), null);
});

test('active response events are recognised', () => {
  assert.strictEqual(ingest.convertResponse(samples[3]).action, 'block');
  assert.strictEqual(ingest.convertResponse(samples[4]).action, 'unblock');
  assert.strictEqual(ingest.convertResponse(samples[0]), null); // an attack alert is not a response event
});

// ---- blocklist: safety rules and status tracking -----------------------------------------------------
test('blocklist only allows unprotected test-network IPs', () => {
  const cfg = bl.loadConfig();
  assert.strictEqual(bl.checkAllowed('192.168.56.30', cfg).ok, true);  // lab address: allowed
  assert.strictEqual(bl.checkAllowed('8.8.8.8', cfg).ok, false);       // public address: refused
  assert.strictEqual(bl.checkAllowed('127.0.0.1', cfg).ok, false);     // protected address: refused
  assert.strictEqual(bl.checkAllowed('not-an-ip', cfg).ok, false);     // garbage: refused
});

test('suspicious -> blocked -> expired lifecycle is tracked', async () => {
  const state = tmpState();
  const cfg = bl.loadConfig();
  bl.markSuspicious('192.168.56.30', 'scan', 'system', state);
  assert.strictEqual(bl.loadState(state)['192.168.56.30'].status, 'suspicious');
  bl.registerBlock('192.168.56.30', -1, 'test', 'wazuh', ['001'], state); // -1 s = already expired
  assert.strictEqual(bl.loadState(state)['192.168.56.30'].status, 'blocked');
  const msgs = await bl.expire({ dryRun: true, cfg, statePath: state });  // dry run: Wazuh is not contacted
  assert.strictEqual(msgs.length, 1);
});

test('dry-run block works and public IPs are refused', async () => {
  const cfg = bl.loadConfig();
  assert.strictEqual((await bl.block('192.168.56.30', { dryRun: true, cfg })).ok, true);
  assert.strictEqual((await bl.block('8.8.8.8', { dryRun: true, cfg })).ok, false);
});

// ---- response script: what it does to the firewall ---------------------------------------------------
test('active response script blocks, refuses and unblocks correctly', () => {
  process.env.IDS_AR_LOG = path.join(os.tmpdir(), 'ar-test.log'); // keep test logs out of /var/ossec
  const calls = [];
  const deps = {
    protectedIps: ['127.0.0.1', '192.168.56.10'],                  // pretend .10 is the Wazuh server
    iptables: { has: () => false, add: (ip) => calls.push('add ' + ip), del: (ip) => calls.push('del ' + ip) }, // fake firewall
  };
  const msg = (cmd, ip, extra) => ({ command: cmd, parameters: { extra_args: extra || [], alert: { data: { srcip: ip } } } });

  assert.strictEqual(ar.handle(msg('add', '192.168.56.30'), deps), 'blocked');            // normal block
  assert.strictEqual(ar.handle(msg('add', '8.8.8.8'), deps), 'refused');                  // public IP
  assert.strictEqual(ar.handle(msg('add', '192.168.56.10'), deps), 'refused');            // the Wazuh server
  assert.strictEqual(ar.handle(msg('add', '192.168.56.30', ['delete']), deps), 'unblocked'); // early unblock
  assert.strictEqual(ar.handle({}, deps), 'error');                                       // empty message
  assert.deepStrictEqual(calls, ['add 192.168.56.30', 'del 192.168.56.30']);              // only the 2 legitimate changes
});
