'use strict';
/**
 * FILE: scripts/verify.js
 * LANGUAGE: Node.js 20+
 *
 * WHAT IT DOES: after the pipeline has run, signs in to the backend like the dashboard does and checks that the
 * attacks Member 2's alert file describes really show up as incidents, with the right type, both detection sources
 * (network + wazuh = "hybrid"), no false positive for normal traffic, and no block for an address outside the lab.
 * Writes test-results/verification.json and exits 1 if a check fails.
 *
 * HOW TO RUN (backend running):
 *   node scripts/verify.js --wazuh ../member2-wazuh-response/output/wazuh_alerts.jsonl
 * OPTIONS: --api <url>  --email <e>  --password <p>  --normal-ip 192.168.56.50  --out <folder>
 * Uses the backend's mock-mode demo account by default (VERIFY_EMAIL / VERIFY_PASSWORD in .env for others).
 */
const fs = require('fs');
const path = require('path');
const { readJsonl, loadEnv, parseArgs } = require('./lib/io');
const { createClient } = require('./lib/http');

// Mirrors Member 3's precedence (config.js): HIGH_VOLUME > BRUTE_FORCE > PORT_SCAN > SUSPICIOUS
const PRECEDENCE = [['high_volume', 'DOS'], ['brute_force', 'BRUTE_FORCE'], ['port_scan', 'PORT_SCAN'], ['suspicious_activity', 'SUSPICIOUS']];
const expectedType = (types) => (PRECEDENCE.find(([raw]) => types.has(raw)) || [])[1];

async function fetchAll(client, route, token, key = 'items') {
  const out = [];
  for (let page = 1; page <= 50; page++) {
    const res = await client.get(`${route}${route.includes('?') ? '&' : '?'}page=${page}&limit=100`, token);
    if (!res.ok) throw new Error(`GET ${route} -> HTTP ${res.status}`);
    const items = Array.isArray(res.data) ? res.data : res.data[key] || [];
    out.push(...items);
    if (Array.isArray(res.data) || page >= (res.data.pages || 1)) break;
  }
  return out;
}

async function main() {
  loadEnv();
  const args = parseArgs(process.argv.slice(2));
  const client = createClient({ apiUrl: args.get('--api', process.env.API_URL || 'http://localhost:4000/api'), ingestKey: '' });
  const outDir = path.resolve(args.get('--out', path.join(__dirname, '..', 'test-results')));
  const wazuhFile = path.resolve(args.get('--wazuh', path.join(__dirname, '..', '..', 'member2-wazuh-response', 'output', 'wazuh_alerts.jsonl')));
  const normalIp = args.get('--normal-ip', '192.168.56.50');

  const login = await client.post('/auth/login', { email: args.get('--email', process.env.VERIFY_EMAIL || 'analyst@ids.lab'), password: args.get('--password', process.env.VERIFY_PASSWORD || 'LabDemo#2026') });
  if (!login.ok) { console.error('Sign-in failed (HTTP ' + login.status + '). Mock mode demo accounts only; set VERIFY_EMAIL/VERIFY_PASSWORD otherwise.'); process.exit(2); }
  const token = login.data.session.access_token;

  const incidents = await fetchAll(client, '/incidents', token);
  const blocklist = await fetchAll(client, '/blocklist', token);
  const responses = await fetchAll(client, '/responses', token);
  const wazuhOverview = (await client.get('/wazuh/overview', token)).data || {};

  // what Member 2 saw, per attacker
  const seen = new Map();
  for (const a of readJsonl(wazuhFile)) {
    if (!seen.has(a.source_ip)) seen.set(a.source_ip, new Set());
    seen.get(a.source_ip).add(a.raw_type);
  }

  const checks = [];
  const check = (name, ok, detail) => { checks.push({ name, ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  (' + detail + ')' : ''}`); };
  const rows = [];

  for (const [ip, types] of seen) {
    const mine = incidents.filter((i) => i.source_ip === ip).sort((a, b) => (a.detected_at < b.detected_at ? 1 : -1));
    const inc = mine[0];
    const want = expectedType(types);
    const blocks = blocklist.filter((b) => b.ip === ip);
    const outside = !ip.startsWith('192.168.56.');
    check(`incident exists for ${ip}`, Boolean(inc), inc ? `${inc.code} ${inc.attack_type} risk ${inc.risk_score} ${inc.severity} ${inc.status}` : 'none found');
    if (!inc) continue;
    check(`${ip} classified as ${want}`, inc.attack_type === want, 'got ' + inc.attack_type);
    const src = inc.sources || [];
    check(`${ip} shows its Wazuh evidence`, src.includes('wazuh'), 'sources: ' + src.join('+'));
    const row = { ip, code: inc.code, type: inc.attack_type, risk: inc.risk_score, severity: inc.severity, status: inc.status, sources: src, blocked_by_backend: blocks.some((b) => ['ACTIVE', 'PENDING', 'APPLIED'].includes(String(b.status))) };
    rows.push(row);
    if (outside) check(`${ip} (outside the lab) was NOT blocked by the backend`, !row.blocked_by_backend);
  }
  // hybrid check only where the network sensor also reported the attacker
  const hybridIps = rows.filter((r) => r.sources.includes('network')).map((r) => r.ip);
  check('at least one attacker was seen by BOTH sensors (hybrid correlation)', hybridIps.length > 0, hybridIps.join(', ') || 'none');
  check(`no incident for normal client ${normalIp} (no false positive)`, !incidents.some((i) => i.source_ip === normalIp));

  const acMentioned = JSON.stringify(wazuhOverview.active_responses || []);
  const reported = [...seen.keys()].filter((ip) => acMentioned.includes(ip));
  console.log(`INFO  Wazuh active responses visible in /wazuh/overview for: ${reported.join(', ') || 'none'}`);
  const autoBlocked = rows.filter((r) => r.blocked_by_backend).map((r) => r.ip);
  console.log(`INFO  backend automatic block (risk >= its threshold): ${autoBlocked.join(', ') || 'none; no incident reached the block threshold'}`);

  const failed = checks.filter((c) => !c.ok).length;
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, 'verification.json'), JSON.stringify({ at: new Date().toISOString(), api: client.base, checks, incidents: rows, wazuh_active_responses_seen_for: reported, responses_total: responses.length }, null, 2));
  console.log(`\n${checks.length - failed}/${checks.length} checks passed`);
  process.exit(failed ? 1 : 0);
}

main().catch((e) => { console.error(e.message); process.exit(2); });
