'use strict';
/**
 * FILE: tests/detectors.test.js
 * Runs every rule on the fake CSVs and checks: attacks raise the right alert, normal traffic raises none,
 * and every alert has the agreed fields. Run:  npm test   (or: node --test tests/detectors.test.js)
 */
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const fs = require('fs');
const { writeFixtures } = require('./makeFixtures');
const { loadCsv } = require('../extraction/parseCsv');
const { runDetectors, toSharedFormat } = require('../rules/runDetectors');

const config = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'config', 'config.json'), 'utf8'));
config.ignore_sources = ['192.168.56.20']; // the target VM: its replies must not count as an attack
const files = writeFixtures(path.join(__dirname, 'fixtures'));
const run = (name) => runDetectors(loadCsv(files[name]), config);

test('normal traffic raises no alerts', () => assert.deepStrictEqual(run('normal'), []));

test('port scan is detected once', () => {
  const a = run('portscan');
  assert.strictEqual(a.length, 1);
  assert.strictEqual(a[0].rawType, 'port_scan');
  assert.strictEqual(a[0].src, '192.168.56.10');
  assert.ok(a[0].evidence.distinct_ports >= config.port_scan.distinct_ports);
});

test('brute force on SSH is detected once (also with True/False flags)', () => {
  const a = run('bruteforce');
  assert.strictEqual(a.length, 1);
  assert.strictEqual(a[0].rawType, 'brute_force');
  assert.strictEqual(a[0].evidence.dstport, 22);
});

test('DoS is detected, without a second suspicious alert for the same source', () => {
  const a = run('dos');
  assert.deepStrictEqual(a.map((x) => x.rawType), ['high_volume']);
  assert.ok(a[0].evidence.packets_per_second > config.high_volume.packets_per_second);
});

test('repeated connections are flagged as suspicious activity', () => {
  const a = run('repeat');
  assert.strictEqual(a.length, 1);
  assert.strictEqual(a[0].rawType, 'suspicious_activity');
  assert.strictEqual(a[0].evidence.dstport, 8080);
});

test('every alert follows the shared format', () => {
  const keys = ['alert_id', 'source', 'source_ip', 'target', 'rule_id', 'raw_type', 'evidence', 'timestamp'];
  const types = ['port_scan', 'brute_force', 'high_volume', 'suspicious_activity'];
  for (const name of ['portscan', 'bruteforce', 'dos', 'repeat']) {
    run(name).forEach((d, i) => {
      const alert = toSharedFormat(d, 'NET-000' + (i + 1), null);
      assert.deepStrictEqual(Object.keys(alert), keys);
      assert.strictEqual(alert.source, 'network');
      assert.ok(types.includes(alert.raw_type));
      assert.match(alert.timestamp, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    });
  }
});
