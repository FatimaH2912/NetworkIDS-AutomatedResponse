#!/usr/bin/env node
'use strict';
/**
 * FILE: integration/scripts/selfCheck.js
 * LANGUAGE: Node.js (no npm packages needed)
 *
 * WHAT IT DOES
 * Tests the integration chain on ONE computer WITHOUT installing anything and WITHOUT the real servers:
 *   - A small stand-in for Member 3's API that uses Member 3's REAL logic (output/handlers.js, correlator, scorer).
 *   - A small stand-in for Member 4's API that uses Member 4's REAL validators (src/services/validate.js and
 *     wazuhIngest.js), so a wrongly shaped incident is rejected exactly as the real backend would reject it.
 * It runs: demo data -> contract check -> feed Member 3 -> bridge to Member 4, and prints what was accepted.
 *
 * IT DOES NOT PROVE the real Express servers, the database, login/roles, or the dashboard work. Those are checked
 * by runEndToEnd.js against the real servers. Use this first: if this fails, the real run will fail too.
 *
 * HOW TO RUN:  node integration/scripts/selfCheck.js     (needs member2 output: cd member2-wazuh-response && npm run simulate)
 */
const http = require('http');
const path = require('path');
const { pathToFileURL } = require('url');
const { PATHS, ROOT, say } = require('./common');
const { makeDemoNetworkAlerts } = require('./makeDemoData');
const { checkFile } = require('./checkContracts');
const { feed } = require('./feedAnalytics');
const { bridge } = require('./bridgeToBackend');
const fs = require('fs');

const m3 = (f) => require(path.join(PATHS.m3Folder, f));

/** Tiny helper: start an HTTP server from a (req, body) => [status, json] function. */
function serve(handler) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      let data = '';
      req.on('data', (c) => (data += c));
      req.on('end', async () => {
        let body; try { body = data ? JSON.parse(data) : undefined; } catch (e) { body = undefined; }
        try {
          const [status, json] = await handler(req, body);
          res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(json));
        } catch (e) { res.writeHead(500, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ error: e.message })); }
      });
    });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
}

async function main() {
  let failures = 0;
  const expect = (cond, msg) => { (cond ? say.ok : say.bad)(msg); if (!cond) failures += 1; };

  // ---------- inputs ----------
  if (!fs.existsSync(PATHS.m2Sim)) { console.error('Run first:  cd member2-wazuh-response && npm run simulate'); process.exit(1); }
  const net = makeDemoNetworkAlerts(require('./common').readJsonl(PATHS.m2Sim));
  fs.mkdirSync(path.dirname(PATHS.demoNetwork), { recursive: true });
  fs.writeFileSync(PATHS.demoNetwork, net.map((a) => JSON.stringify(a)).join('\n') + '\n');
  say.step(1, 'Contract check of the alert files');
  for (const f of [PATHS.demoNetwork, PATHS.m2Sim]) { const r = checkFile(f); expect(!r.problems.length, require('path').basename(f) + ': ' + r.count + ' alerts follow the shared contract'); }

  // ---------- stand-in for Member 3 (REAL handlers) ----------
  const { createMemoryStore } = m3('output/store.memory.js');
  const { ingestAlerts, ingestResponses, getIncidentWithEvidence } = m3('output/handlers.js');
  const store = createMemoryStore();
  const s3 = await serve(async (req, body) => {
    const u = new URL(req.url, 'http://x');
    if (req.method === 'POST' && u.pathname === '/alerts') { const r = await ingestAlerts(store, body, { format: u.searchParams.get('format') || 'auto' }); return [r.accepted ? 200 : 400, r]; }
    if (req.method === 'POST' && u.pathname === '/responses') { const r = await ingestResponses(store, body); return [200, { processed: r.length, results: r }]; }
    if (req.method === 'GET' && u.pathname === '/incidents') return [200, await store.listIncidents()];
    if (req.method === 'GET' && u.pathname.startsWith('/incidents/')) { const r = await getIncidentWithEvidence(store, decodeURIComponent(u.pathname.slice(11))); return r ? [200, r] : [404, {}]; }
    if (u.pathname === '/blocklist') return [200, await store.listBlocklist()];
    if (u.pathname === '/audit') return [200, await store.listAudit()];
    return [404, { error: 'not found' }];
  });

  // ---------- stand-in for Member 4 (REAL validators + real Wazuh ingest) ----------
  const V = await import(pathToFileURL(path.join(PATHS.m4Folder, 'src/services/validate.js')).href);
  const W = await import(pathToFileURL(path.join(PATHS.m4Folder, 'src/services/wazuhIngest.js')).href);
  const rows = {}; let nextId = 1;
  const memStore = {
    async list(t, f) { return (rows[t] || []).filter((r) => !f || Object.entries(f).every(([k, v]) => r[k] === v)); },
    async insert(t, r) { const row = { id: nextId++, ...r }; (rows[t] = rows[t] || []).push(row); return row; },
    async update(t, id, p) { const r = (rows[t] || []).find((x) => x.id === id); Object.assign(r, p); return r; },
  };
  const wz = W.createWazuhIngest({ store: memStore, audit: async () => {} });
  const incidents = [];
  const s4 = await serve(async (req, body) => {
    if (req.headers['x-ingest-key'] !== 'dev-ingest-key') return [401, { error: 'bad key' }];
    try {
      if (req.url.endsWith('/ingest/incidents')) {
        V.validateScoredIncident(body);
        const old = incidents.find((i) => i.correlation_key === body.correlation_key);
        if (old) return [200, { incident: old, created: false, merged: true }];
        const inc = { ...body, code: 'INC-' + String(incidents.length + 1).padStart(4, '0') }; incidents.push(inc);
        return [201, { incident: { code: inc.code }, created: true, auto_response: body.risk_score >= 81 && /^192\.168\.56\./.test(body.source_ip) ? { action: 'BLOCK_IP (stub)' } : null }];
      }
      if (req.url.endsWith('/wazuh/agents')) return [200, await wz.upsertAgents(body)];
      if (req.url.endsWith('/wazuh/active-responses')) { const r = await wz.reportActiveResponse(body); return [r.matched ? 200 : 201, r]; }
    } catch (e) { if (e.errors) return [400, { errors: e.errors }]; throw e; }
    return [404, { error: 'not found' }];
  });

  const A = 'http://127.0.0.1:' + s3.address().port;
  const B = 'http://127.0.0.1:' + s4.address().port + '/api';
  try {
    say.step(2, 'Feed Member 1 + Member 2 alerts into Member 3 (real logic)');
    const f = await feed({ analyticsUrl: A, simulated: true });
    expect(f.accepted === f.alerts_sent && f.rejected === 0, f.accepted + '/' + f.alerts_sent + ' alerts accepted, ' + f.rejected + ' rejected');
    const inc3 = await store.listIncidents();
    inc3.forEach((i) => say.info(i.src_ip.padEnd(14) + i.attack_type.padEnd(12) + 'score ' + String(i.risk_score).padEnd(4) + i.sources.join('+')));
    expect(inc3.some((i) => i.correlated), 'Member 3 produced at least one hybrid (correlated) incident');
    expect(inc3.some((i) => i.sources.join() === 'network') && inc3.some((i) => i.sources.join() === 'wazuh'), 'network-only and wazuh-only incidents also present');

    const blocks = await store.listBlocklist();
    const flood = blocks.find((b) => b.src_ip === '192.168.56.32');
    expect(Boolean(flood) && ['requested', 'active', 'removed'].includes(flood.status), 'Member 3 requested a block for the DoS source 192.168.56.32 (score >= 81); status now: ' + (flood && flood.status));
    expect(!blocks.some((b) => b.src_ip === '203.0.113.9'), 'No block for the outside address 203.0.113.9 (safety rule)');

    say.step(3, 'Bridge Member 3 incidents to Member 4 (real validators)');
    const b = await bridge({ analyticsUrl: A, backendUrl: B, simulated: true });
    b.errors.forEach((e) => say.bad('rejected: ' + e.incident + ' ' + JSON.stringify(e.detail)));
    expect(b.errors.length === 0 && b.incidents.length === inc3.length, b.incidents.length + '/' + inc3.length + ' incidents accepted by the backend validators');
    expect(b.agents && (b.agents.created + b.agents.updated) >= 1, 'Wazuh agent record accepted: ' + JSON.stringify(b.agents));
    expect(b.active_responses.length >= 1 && b.active_responses.every((r) => r.status < 400), b.active_responses.length + ' Wazuh active-response reports accepted');
    const again = await bridge({ analyticsUrl: A, backendUrl: B, simulated: true });
    expect(again.incidents.every((i) => i.created === false), 'Sending the same incidents again creates no duplicates');
  } finally { s3.close(); s4.close(); }

  console.log('\n' + (failures ? failures + ' check(s) FAILED' : 'Self-check passed: the data formats of Members 1-4 fit together.'));
  process.exit(failures ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
