#!/usr/bin/env node
'use strict';
/**
 * FILE: integration/scripts/checkContracts.js
 * LANGUAGE: Node.js
 *
 * WHAT IT DOES
 * Checks that the alert files written by Member 1 (network) and Member 2 (Wazuh) follow the shared format in
 * shared/contracts/detection-alert.json, BEFORE anything is sent to Member 3. Catching a wrong field name here is
 * much cheaper than finding it later as "the dashboard shows nothing".
 *
 * Required fields (from the contract): alert_id, source (network|wazuh), source_ip, target, rule_id,
 * raw_type (port_scan|brute_force|high_volume|suspicious_activity), evidence (object), timestamp (ISO 8601).
 *
 * HOW TO RUN:  node integration/scripts/checkContracts.js [file1.jsonl file2.jsonl ...]
 * Without arguments it checks whichever of these exist: Member 1 real output, Member 2 real output,
 * Member 2 simulated output, and the demo network alerts.   Exit code 0 = all good, 1 = problems found.
 */
const { PATHS, readJsonl, say } = require('./common');

const RAW_TYPES = ['port_scan', 'brute_force', 'high_volume', 'suspicious_activity'];
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

/** Returns a list of problems for ONE alert (empty list = valid). */
function checkAlert(a) {
  const p = [];
  if (!a || typeof a !== 'object') return ['not an object'];
  if (typeof a.alert_id !== 'string' || !a.alert_id) p.push('alert_id missing');
  if (!['network', 'wazuh'].includes(a.source)) p.push('source must be "network" or "wazuh"');
  if (typeof a.source_ip !== 'string' || !IPV4.test(a.source_ip)) p.push('source_ip is not a valid IPv4 address');
  if (typeof a.target !== 'string' || !a.target) p.push('target missing');
  if (typeof a.rule_id !== 'string' || !a.rule_id) p.push('rule_id missing');
  if (!RAW_TYPES.includes(a.raw_type)) p.push('raw_type "' + a.raw_type + '" is not one of ' + RAW_TYPES.join('|'));
  if (!a.evidence || typeof a.evidence !== 'object' || Array.isArray(a.evidence)) p.push('evidence must be an object');
  if (typeof a.timestamp !== 'string' || Number.isNaN(Date.parse(a.timestamp))) p.push('timestamp is not an ISO-8601 date');
  return p;
}

/** Checks a whole file. Returns { file, count, problems:[{line, alert_id, issues}] }. */
function checkFile(file) {
  const alerts = readJsonl(file);
  const problems = [];
  const ids = new Set();
  alerts.forEach((a, i) => {
    const issues = checkAlert(a);
    if (a && ids.has(a.alert_id)) issues.push('duplicate alert_id inside the file');
    if (a) ids.add(a.alert_id);
    if (issues.length) problems.push({ line: i + 1, alert_id: a && a.alert_id, issues });
  });
  return { file, count: alerts.length, problems };
}

function main() {
  const args = process.argv.slice(2);
  const fs = require('fs');
  const files = args.length ? args : [PATHS.m1Real, PATHS.m1Sample, PATHS.m2Real, PATHS.m2Sim, PATHS.demoNetwork].filter((f) => fs.existsSync(f));
  if (!files.length) { console.log('No alert files found yet. Run Member 1 / Member 2 first (or npm run demo).'); process.exit(1); }
  let bad = 0;
  for (const f of files) {
    const r = checkFile(f);
    const name = require('path').relative(process.cwd(), f);
    if (r.problems.length) {
      bad += r.problems.length;
      say.bad(name + ': ' + r.problems.length + ' of ' + r.count + ' alerts have problems');
      r.problems.slice(0, 5).forEach((x) => say.info('line ' + x.line + ' (' + x.alert_id + '): ' + x.issues.join('; ')));
    } else say.ok(name + ': all ' + r.count + ' alerts follow the shared contract');
  }
  process.exit(bad ? 1 : 0);
}

module.exports = { checkAlert, checkFile };
if (require.main === module) main();
