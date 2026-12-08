#!/usr/bin/env node
'use strict';
/**
 * FILE: integration/scripts/verifyBackend.js
 * LANGUAGE: Node.js
 *
 * WHAT IT DOES
 * Asks Member 4's backend (the same API the dashboard uses) whether the whole chain worked, and prints PASS / FAIL for
 * each proposal test case that can be checked automatically:
 *   - incidents exist, with the right attack types                       (test cases 2, 3, 4: detection)
 *   - at least one HYBRID incident (network + Wazuh) and one single-source  (test case 5: hybrid vs single source)
 *   - a block exists on the blocklist, and the audit log recorded it       (test case 6: automated response + audit)
 *   - a viewer account is refused when it tries to block an IP             (test case 7: role-based access control)
 *   - Wazuh agents / active responses reached the Wazuh page               (Wazuh integration)
 * Uses the demo accounts of Member 4's mock mode. With a real database, set ADMIN_EMAIL, ANALYST_EMAIL, VIEWER_EMAIL, DEMO_PASSWORD.
 *
 * Exports verify() -> { checks:[{name,pass,detail}], passed, failed } and is used by runEndToEnd.js.
 */
const { URLS, ACCOUNTS, http, say } = require('./common');

async function login(base, who) {
  const acct = {
    email: process.env[who.toUpperCase() + '_EMAIL'] || ACCOUNTS[who].email,
    password: process.env.DEMO_PASSWORD || ACCOUNTS[who].password,
  };
  const r = await http('POST', base + '/auth/login', { body: acct });
  const token = r.json && r.json.session && r.json.session.access_token;
  if (!token) throw new Error('Login failed for ' + acct.email + ' (HTTP ' + r.status + ')');
  return { Authorization: 'Bearer ' + token };
}

async function verify(opts) {
  const base = ((opts && opts.backendUrl) || URLS.backend);
  const checks = [];
  const add = (name, pass, detail) => checks.push({ name, pass: Boolean(pass), detail: detail || '' });

  const admin = await login(base, 'admin');
  const analyst = await login(base, 'analyst');
  const viewer = await login(base, 'viewer');

  const inc = await http('GET', base + '/incidents?limit=200', { headers: analyst });
  const items = (inc.json && inc.json.items) || [];
  // The seeded demo data also lives here in mock mode, so only look at incidents from the pipeline (lab addresses .30-.40).
  const mine = items.filter((i) => /^192\.168\.56\.(3\d|40)$/.test(i.source_ip));
  add('Backend returns incidents created from the pipeline', mine.length >= 3, mine.length + ' incidents from 192.168.56.30-40');
  const types = new Set(mine.map((i) => i.attack_type));
  add('Port scan, brute force and DoS incidents all present', ['PORT_SCAN', 'BRUTE_FORCE', 'DOS'].every((t) => types.has(t)), [...types].join(', '));
  const srcs = (i) => (Array.isArray(i.sources) ? i.sources : []).slice().sort().join('+');
  add('At least one HYBRID incident (network + wazuh)', mine.some((i) => srcs(i) === 'network+wazuh'), mine.map((i) => i.source_ip + ':' + srcs(i)).join(', '));
  add('At least one network-only and one wazuh-only incident', mine.some((i) => srcs(i) === 'network') && mine.some((i) => srcs(i) === 'wazuh'), '');

  const bl = await http('GET', base + '/blocklist', { headers: analyst });
  const blocks = Array.isArray(bl.json) ? bl.json : [];
  add('Blocklist contains a block for a pipeline incident', blocks.some((b) => /^192\.168\.56\.(3\d|40)$/.test(b.ip || b.source_ip || '')), blocks.length + ' blocklist rows');

  const au = await http('GET', base + '/audit-logs?limit=200', { headers: admin });
  const logs = (au.json && au.json.items) || [];
  const actions = new Set(logs.map((l) => l.action));
  add('Audit log recorded incident creation', actions.has('INCIDENT_CREATED'), '');
  add('Audit log recorded a successful block or a Wazuh active response', logs.some((l) => (l.action === 'IP_BLOCKED' && l.result === 'SUCCESS') || l.action === 'WAZUH_ACTIVE_RESPONSE'), [...actions].join(', '));

  const denied = await http('POST', base + '/responses/block', { headers: viewer, body: { ip: '192.168.56.99', reason: 'rbac test' } });
  add('Viewer role is refused when blocking an IP (HTTP 403)', denied.status === 403, 'got HTTP ' + denied.status);

  const wz = await http('GET', base + '/wazuh/overview', { headers: analyst });
  add('Wazuh page has agent data from Member 2', wz.ok && JSON.stringify(wz.json).includes('victim-01'), 'HTTP ' + wz.status);

  const passed = checks.filter((c) => c.pass).length;
  return { checks, passed, failed: checks.length - passed };
}

module.exports = { verify, login };

if (require.main === module) {
  verify().then((r) => {
    r.checks.forEach((c) => (c.pass ? say.ok : say.bad)(c.name + (c.detail ? '  [' + c.detail + ']' : '')));
    console.log('\n' + r.passed + ' passed, ' + r.failed + ' failed');
    process.exit(r.failed ? 1 : 0);
  }).catch((e) => { say.bad(e.message + '\n  (Is Member 4 running on :4000?  cd member4-backend && npm install && npm start)'); process.exit(1); });
}
