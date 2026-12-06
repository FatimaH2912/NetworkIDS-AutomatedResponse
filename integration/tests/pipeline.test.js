'use strict';
// End-to-end test of scripts/pipeline.js against a FAKE backend (a local HTTP server), using Member 3's real code.
// Checks: what is sent, in what order, that a second pass sends nothing new, and that failures give a non-zero count.
// Run: npm test   (no real backend needed)
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const { runOnce, loadAnalytics, resolveOptions } = require('../scripts/pipeline');
const { createClient } = require('../scripts/lib/http');

const T = (s) => `2026-12-06T10:${s}Z`;
const net = (id, rule, raw, ts, ev) => ({ alert_id: id, source: 'network', source_ip: '192.168.56.10', target: '192.168.56.20', rule_id: rule, raw_type: raw, evidence: ev, timestamp: ts });
const waz = (id, ts) => ({ alert_id: id, source: 'wazuh', source_ip: '192.168.56.10', target: '192.168.56.20', rule_id: 'WAZUH-100120', raw_type: 'brute_force', evidence: { wazuh_rule_level: 10, agent_id: '001', agent_name: 'victim-01', dstport: '22' }, timestamp: ts });

function setup(t, { failIncidents = false } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ids-int-'));
  const write = (n, rows) => fs.writeFileSync(path.join(dir, n), rows.map((r) => JSON.stringify(r)).join('\n') + '\n');
  write('net.jsonl', [net('NET-0001', 'NET-BRUTEFORCE', 'brute_force', T('00:10'), { connection_count: 40, window_seconds: 30, dstport: 22, protocol: 'TCP', pcap_file: 'evidence_001.pcap' })]);
  write('waz.jsonl', [waz('WAZ-1', T('00:20')), waz('WAZ-2', T('00:21'))]);
  write('resp.jsonl', [{ response_id: 'RSP-1', action: 'block', source_ip: '192.168.56.10', agent_id: '001', agent_name: 'victim-01', status: 'completed', timestamp: T('00:25') }, { response_id: 'RSP-2', action: 'unblock', source_ip: '192.168.56.10', agent_id: '001', status: 'completed', timestamp: T('10:25') }]);
  const calls = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      calls.push({ method: req.method, url: req.url, key: req.headers['x-ingest-key'], body: body ? JSON.parse(body) : null });
      const bad = failIncidents && req.url.endsWith('/incidents');
      res.writeHead(bad ? 400 : 200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(bad ? { errors: [{ field: 'x', message: 'nope' }] } : { ok: true, incident: { code: 'INC-1' } }));
    });
  });
  return new Promise((resolve) => server.listen(0, () => {
    t.after(() => { server.close(); fs.rmSync(dir, { recursive: true, force: true }); });
    const opts = resolveOptions(['--network', path.join(dir, 'net.jsonl'), '--wazuh', path.join(dir, 'waz.jsonl'), '--responses', path.join(dir, 'resp.jsonl'), '--api', `http://localhost:${server.address().port}/api`, '--key', 'k1', '--out', path.join(dir, 'out')], {});
    resolve({ opts, calls, dir, client: createClient({ apiUrl: opts.apiUrl, ingestKey: 'k1' }) });
  }));
}
const fresh = () => ({ analytics: loadAnalytics(), sent: new Map(), sentResponses: new Set(), trafficSent: false });
const quiet = async (fn) => { const l = console.log; console.log = () => {}; try { return await fn(); } finally { console.log = l; } };

test('one correlated incident, agent first, block result last, key header on every call', async (t) => {
  const { opts, calls, client } = await setup(t);
  const s = await quiet(() => runOnce(opts, fresh(), client));
  assert.equal(s.failures, 0);
  assert.deepEqual(calls.map((c) => c.url.replace('/api/ingest', '')), ['/wazuh/agents', '/incidents', '/wazuh/active-responses']);
  assert.ok(calls.every((c) => c.key === 'k1'));
  const inc = calls[1].body;
  assert.equal(inc.attack_type, 'BRUTE_FORCE');
  assert.equal(inc.alerts.length, 3);                       // 1 network + 2 wazuh alerts merged into ONE incident
  assert.deepEqual([...new Set(inc.alerts.map((a) => a.source))].sort(), ['network', 'wazuh']);
  assert.match(inc.alerts.find((a) => a.source === 'network').alert_id, /^NET-0001-[0-9a-f]{8}$/);
  assert.equal(calls[2].body.status, 'EXECUTED');           // the unblock event was not sent
});

test('a second pass over unchanged files sends nothing (safe to run again / --follow)', async (t) => {
  const { opts, calls, client } = await setup(t);
  const state = fresh();
  await quiet(() => runOnce(opts, state, client));
  const n = calls.length;
  await quiet(() => runOnce(opts, state, client));
  assert.equal(calls.length, n);
});

test('a new alert for the same attack re-sends the SAME correlation_key (backend merges it)', async (t) => {
  const { opts, calls, dir, client } = await setup(t);
  const state = fresh();
  await quiet(() => runOnce(opts, state, client));
  const key1 = calls.find((c) => c.url.endsWith('/incidents')).body.correlation_key;
  fs.appendFileSync(path.join(dir, 'waz.jsonl'), JSON.stringify(waz('WAZ-3', T('00:40'))) + '\n');
  await quiet(() => runOnce(opts, state, client));
  const incCalls = calls.filter((c) => c.url.endsWith('/incidents'));
  assert.equal(incCalls.length, 2);
  assert.equal(incCalls[1].body.correlation_key, key1);
  assert.equal(incCalls[1].body.alerts.length, 4);
});

test('when the backend refuses an incident the failure is counted and it is retried next pass', async (t) => {
  const { opts, calls, client } = await setup(t, { failIncidents: true });
  const state = fresh();
  const s = await quiet(() => runOnce(opts, state, client));
  assert.equal(s.failures, 1);
  await quiet(() => runOnce(opts, state, client));
  assert.equal(calls.filter((c) => c.url.endsWith('/incidents')).length, 2);
});

test('--dry-run makes no HTTP calls but still writes the payloads', async (t) => {
  const { opts, calls, client } = await setup(t);
  const s = await quiet(() => runOnce({ ...opts, dryRun: true }, fresh(), client));
  assert.equal(calls.length, 0);
  assert.equal(s.failures, 0);
  const body = JSON.parse(fs.readFileSync(path.join(opts.out, 'payload_incidents.json'), 'utf8'));
  assert.equal(body.length, 1);
});
