'use strict';
/**
 * FILE: scripts/pipeline.js   (the main integration program)
 * LANGUAGE: Node.js 20+, no npm packages.
 *
 * WHAT IT DOES
 *   Runs the whole chain after detection:
 *     1. reads Member 1's network alerts and Member 2's Wazuh alerts (.jsonl files)
 *     2. runs them through Member 3's REAL code: convert -> dedupe -> correlate -> classify -> risk score
 *     3. translates each Member 3 incident into the backend's format (scripts/lib/adapter.js)
 *     4. sends to Member 4's backend:  incidents, Wazuh agents, Wazuh active-response results, optional traffic totals
 *   The backend then applies the automatic response (block / mark suspicious) and the dashboard shows the result.
 *
 * HOW TO RUN (from the integration folder; backend must be running unless --dry-run)
 *   node scripts/pipeline.js                         process the default files once
 *   node scripts/pipeline.js --follow                keep watching the files and send new alerts (every 3 s)
 *   node scripts/pipeline.js --dry-run               do everything except the HTTP calls; payloads go to test-results/
 *   node scripts/pipeline.js --network a.jsonl --wazuh b.jsonl --responses c.jsonl
 *   node scripts/pipeline.js --csv member1-network-detection/output/csv/portscan.csv   also send traffic totals ONCE
 * OPTIONS: --api <url>  --key <ingest key>  --out <folder>  --since <ISO time>
 *
 * Safe to run again: the backend merges incidents by correlation_key and ignores repeated alert ids.
 * Exit code is 1 if the backend refused anything (so it can be used in scripts).
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { readJsonl, loadEnv, parseArgs, sleep } = require('./lib/io');
const { createClient } = require('./lib/http');
const A = require('./lib/adapter');

const ROOT = path.join(__dirname, '..', '..');
const M1 = path.join(ROOT, 'member1-network-detection');
const M2 = path.join(ROOT, 'member2-wazuh-response');
const M3 = path.join(ROOT, 'member3-analytics-evaluation');

/** Loads Member 3's code lazily so a missing folder gives a clear message. */
function loadAnalytics() {
  try {
    return {
      ingestAlerts: require(path.join(M3, 'output', 'handlers')).ingestAlerts,
      createMemoryStore: require(path.join(M3, 'output', 'store.memory')).createMemoryStore,
      m3config: require(path.join(M3, 'config')),
    };
  } catch (e) {
    throw new Error('Cannot load member3-analytics-evaluation (' + e.message + '). Run from the repository, not a copy of this folder.');
  }
}

function resolveOptions(argv, env = process.env) {
  const args = parseArgs(argv);
  const rel = (p) => path.resolve(path.join(__dirname, '..'), p);
  return {
    network: path.resolve(args.get('--network', env.NETWORK_ALERTS ? rel(env.NETWORK_ALERTS) : path.join(M1, 'output', 'network_alerts.jsonl'))),
    wazuh: path.resolve(args.get('--wazuh', env.WAZUH_ALERTS ? rel(env.WAZUH_ALERTS) : path.join(M2, 'output', 'wazuh_alerts.jsonl'))),
    responses: path.resolve(args.get('--responses', env.WAZUH_RESPONSES ? rel(env.WAZUH_RESPONSES) : path.join(M2, 'output', 'wazuh_responses.jsonl'))),
    csv: args.all('--csv').map((f) => path.resolve(f)),
    apiUrl: args.get('--api', env.API_URL || 'http://localhost:4000/api'),
    ingestKey: args.get('--key', env.INGEST_API_KEY || 'dev-ingest-key'),
    out: path.resolve(args.get('--out', path.join(__dirname, '..', 'test-results'))),
    since: args.get('--since', null),
    dryRun: args.has('--dry-run'),
    follow: args.has('--follow'),
    thresholds: { blockThreshold: Number(env.BLOCK_THRESHOLD || 81), markThreshold: Number(env.MARK_THRESHOLD || 61) },
  };
}

const digest = (o) => crypto.createHash('sha1').update(JSON.stringify(o)).digest('hex');

/**
 * One full pass. `state` remembers what was already sent, so --follow only sends what changed.
 * Returns a summary object (also written to <out>/last_run.json).
 */
async function runOnce(opts, state, client) {
  const { ingestAlerts, createMemoryStore, m3config } = state.analytics;
  const summary = { at: new Date().toISOString(), inputs: {}, incidents: [], agents: null, active_responses: [], traffic: null, failures: 0 };

  // ---- 1. read ------------------------------------------------------------------------------------------
  let network = A.stabilizeAlertIds(readJsonl(opts.network));
  let wazuh = readJsonl(opts.wazuh);
  const responses = readJsonl(opts.responses);
  if (opts.since) {
    const t = Date.parse(opts.since);
    network = network.filter((a) => Date.parse(a.timestamp) >= t);
    wazuh = wazuh.filter((a) => Date.parse(a.timestamp) >= t);
  }
  summary.inputs = { network_alerts: network.length, wazuh_alerts: wazuh.length, wazuh_responses: responses.length };

  // ---- 2. Member 3 analytics (real code, in memory) -----------------------------------------------------
  // blockThreshold = Infinity: the backend is the ONE place that decides to block (it checks the allowed
  // networks and writes the audit log). Without this, Member 3 would also queue its own, separate block request.
  const store = createMemoryStore();
  const cfg = { ...m3config, blockThreshold: Infinity };
  const result = await ingestAlerts(store, [...network, ...wazuh], { format: 'group', cfg });
  summary.rejected_alerts = result.rejected;
  const incidents = await store.listIncidents();

  // ---- 3. translate -------------------------------------------------------------------------------------
  const payloads = [];
  for (const inc of incidents) {
    const alerts = await store.getAlertsByIds(inc.alert_ids);
    payloads.push({ inc, body: A.toBackendIncident(inc, alerts, opts.thresholds) });
  }
  const agents = A.buildAgents(wazuh, responses);
  const acPayloads = responses.map((r) => A.toActiveResponse(r)).filter(Boolean);

  fs.mkdirSync(opts.out, { recursive: true });
  fs.writeFileSync(path.join(opts.out, 'payload_incidents.json'), JSON.stringify(payloads.map((p) => p.body), null, 2));
  fs.writeFileSync(path.join(opts.out, 'payload_agents.json'), JSON.stringify(agents, null, 2));
  fs.writeFileSync(path.join(opts.out, 'payload_active_responses.json'), JSON.stringify(acPayloads, null, 2));

  const record = (kind, label, res, extra = {}) => {
    const ok = opts.dryRun || (res && res.ok);
    if (!ok) summary.failures++;
    console.log(`${ok ? 'OK  ' : 'FAIL'} ${kind} ${label}${res ? ' -> HTTP ' + res.status : ' (dry run)'}${ok ? '' : ' ' + JSON.stringify(res.data && (res.data.errors || res.data.error))}`);
    return { label, status: res ? res.status : 'dry-run', ok, ...extra };
  };

  // ---- 4a. agents first, so alerts and responses can be linked to a named agent ------------------------
  if (agents.length) {
    const h = digest(agents);
    if (state.sent.get('agents') !== h) {
      const res = opts.dryRun ? null : await client.ingest('/wazuh/agents', { agents });
      const r = record('agents   ', agents.map((a) => a.agent_id + ':' + a.name).join(', '), res, { count: agents.length });
      if (r.ok) state.sent.set('agents', h);
      summary.agents = r;
    }
  }

  // ---- 4b. incidents (the backend decides the automatic response here) ---------------------------------
  for (const { inc, body } of payloads) {
    const h = digest(body);
    if (state.sent.get(body.correlation_key) === h) continue; // unchanged since last pass
    const res = opts.dryRun ? null : await client.ingest('/incidents', body);
    const auto = res && res.data ? res.data.auto_response : undefined;
    const r = record('incident ', `${body.source_ip} ${body.attack_type} risk ${body.risk_score} [${inc.sources.join('+')}]`, res, {
      correlation_key: body.correlation_key, attack_type: body.attack_type, risk_score: body.risk_score, sources: inc.sources,
      created: res ? res.status === 201 : undefined, code: res && res.data && res.data.incident ? res.data.incident.code : undefined, auto_response: auto,
    });
    if (r.ok) state.sent.set(body.correlation_key, h);
    summary.incidents.push(r);
  }

  // ---- 4c. Member 2's block results (after incidents: the backend records a PENDING block, this confirms it) ----
  for (const ac of acPayloads) {
    const key = 'ar|' + ac.agent_id + '|' + ac.srcip + '|' + ac.at;
    if (state.sentResponses.has(key)) continue;
    const res = opts.dryRun ? null : await client.ingest('/wazuh/active-responses', ac);
    const r = record('response ', `block ${ac.srcip} on agent ${ac.agent_id} ${ac.status}`, res, { matched_backend_block: res && res.data ? res.data.matched : undefined });
    if (r.ok) state.sentResponses.add(key);
    summary.active_responses.push(r);
  }

  // ---- 4d. traffic totals (backend ADDS to existing buckets, so only ever send each CSV once) ----------
  if (opts.csv.length && !state.trafficSent) {
    const { loadCsv } = require(path.join(M1, 'extraction', 'parseCsv'));
    const rows = opts.csv.flatMap((f) => loadCsv(f));
    const buckets = A.buildTrafficBuckets(rows);
    const res = opts.dryRun ? null : await client.ingest('/traffic', { buckets });
    summary.traffic = record('traffic  ', `${rows.length} packets in ${buckets.length} hourly bucket(s)`, res);
    state.trafficSent = true;
  }

  fs.writeFileSync(path.join(opts.out, 'last_run.json'), JSON.stringify(summary, null, 2));
  return summary;
}

async function main() {
  loadEnv();
  const argv = process.argv.slice(2);
  const opts = resolveOptions(argv);
  const client = createClient({ apiUrl: opts.apiUrl, ingestKey: opts.ingestKey });
  const state = { analytics: loadAnalytics(), sent: new Map(), sentResponses: new Set(), trafficSent: false };

  if (!opts.dryRun) {
    try {
      const h = await client.get('/health');
      if (!h.ok) throw new Error('HTTP ' + h.status);
      console.log(`Backend reachable at ${client.base} (mode: ${h.data && h.data.mode})`);
    } catch (e) {
      console.error(`Cannot reach the backend at ${client.base}: ${e.message}\nStart it with:  cd member4-backend && npm start   (or use --dry-run)`);
      process.exit(2);
    }
  }
  console.log(`Network alerts : ${opts.network}\nWazuh alerts   : ${opts.wazuh}\nWazuh responses: ${opts.responses}\n`);

  let s = await runOnce(opts, state, client);
  console.log(`\n${s.inputs.network_alerts} network + ${s.inputs.wazuh_alerts} wazuh alerts -> ${s.incidents.length} incident(s) sent, ${s.failures} failure(s)`);
  if (!opts.follow) process.exit(s.failures ? 1 : 0);

  console.log('Watching for new alerts ... (Ctrl+C to stop)');
  const stamp = () => [opts.network, opts.wazuh, opts.responses].map((f) => (fs.existsSync(f) ? fs.statSync(f).mtimeMs + ':' + fs.statSync(f).size : '-')).join('|');
  let last = stamp();
  for (;;) {
    await sleep(3000);
    const now = stamp();
    if (now === last) continue;
    last = now;
    try { s = await runOnce(opts, state, client); } catch (e) { console.error('WARN: pass failed:', e.message); }
  }
}

module.exports = { resolveOptions, runOnce, loadAnalytics };
if (require.main === module) main().catch((e) => { console.error(e.message); process.exit(1); });
