'use strict';
/**
 * FILE: scripts/runDemo.js   (one-command end-to-end demo, no VMs needed)
 * LANGUAGE: Node.js 20+
 *
 * WHAT IT DOES (every step uses the members' REAL code; only the input data is simulated):
 *   1. Member 2: tests/simulateAttacks.js -> dummy Wazuh alerts + block results for 4 attackers (+1 outside the lab)
 *   2. Member 1: dummy packet tables for the SAME attackers -> rules/runDetectors.js -> network alerts
 *   3. Member 4: starts the backend in mock mode on its own port (skip with --api to use one that is already running)
 *   4. scripts/pipeline.js: Member 3 analytics -> backend ingest (incidents, agents, block results, traffic)
 *   5. scripts/verify.js: checks the result through the backend's public API, as the dashboard would see it
 *
 * HOW TO RUN (from the integration folder):
 *   node scripts/runDemo.js                 full demo with a throw-away backend
 *   node scripts/runDemo.js --dry-run       steps 1, 2, 4 only; nothing is sent, payloads go to test-results/
 *   node scripts/runDemo.js --keep          leave the backend running afterwards (open the dashboard against it)
 * OPTIONS: --port 4055   --api http://host:4000/api --key <ingest key>
 *          --block-at 50   lower the automatic-block score (backend AND pipeline) to see the block chain; default 81 (the project value)
 *
 * Everything generated goes to demo/run/ and test-results/. The alerts are marked "simulated": do NOT present
 * these results as live detections in the report (the same rule Member 2's README sets).
 */
const fs = require('fs');
const path = require('path');
const { spawn, spawnSync } = require('child_process');
const { readJsonl, parseArgs, sleep } = require('./lib/io');
const { writeCsvs } = require('./lib/synthTraffic');

const INTEG = path.join(__dirname, '..');
const ROOT = path.join(INTEG, '..');
const M1 = path.join(ROOT, 'member1-network-detection');
const M2 = path.join(ROOT, 'member2-wazuh-response');
const M4 = path.join(ROOT, 'member4-backend');
const RUN = path.join(INTEG, 'demo', 'run');

const args = parseArgs(process.argv.slice(2));
const dryRun = args.has('--dry-run');
const keep = args.has('--keep');
const port = args.get('--port', '4055');
const external = args.get('--api', null);
const apiUrl = external || `http://localhost:${port}/api`;
const ingestKey = args.get('--key', 'demo-ingest-key');
const blockAt = args.get('--block-at', null);

function step(n, text) { console.log(`\n=== Step ${n}: ${text} ===`); }
function run(cmd, argv, opts = {}) {
  const r = spawnSync(cmd, argv, { stdio: 'inherit', ...opts });
  if (r.status !== 0) { console.error(`\nStep failed: ${cmd} ${argv.join(' ')} (exit ${r.status})`); process.exit(r.status || 1); }
}

async function waitForBackend(url, ms = 20000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try { if ((await fetch(url + '/health')).ok) return; } catch (e) { /* not up yet */ }
    await sleep(300);
  }
  throw new Error('backend did not start within ' + ms / 1000 + ' s');
}

async function main() {
  fs.rmSync(RUN, { recursive: true, force: true });
  fs.mkdirSync(RUN, { recursive: true });

  // ---- 1. Member 2 simulation ---------------------------------------------------------------------
  step(1, 'Member 2 simulates the Wazuh side (dummy logs -> real rules/ingestion/blocklist code)');
  const m2out = path.join(RUN, 'member2');
  run('node', [path.join(M2, 'tests', 'simulateAttacks.js'), '--out-dir', m2out], { cwd: M2, stdio: ['ignore', 'ignore', 'inherit'] });
  const wazuh = readJsonl(path.join(m2out, 'wazuh_alerts.jsonl'));
  console.log(`${wazuh.length} Wazuh alerts, ${readJsonl(path.join(m2out, 'wazuh_responses.jsonl')).length} block/unblock results`);

  // ---- 2. Member 1 detection on matching traffic --------------------------------------------------
  step(2, 'Member 1 detects the same attackers from (dummy) network traffic');
  const first = new Map(); // attacker ip -> first Wazuh alert time (epoch seconds)
  for (const a of wazuh) { const t = Date.parse(a.timestamp) / 1000; if (!first.has(a.source_ip) || t < first.get(a.source_ip)) first.set(a.source_ip, t); }
  const byRule = (rule) => [...first.entries()].find(([ip]) => wazuh.some((a) => a.source_ip === ip && a.rule_id === rule));
  const victim = (wazuh[0] || {}).target || '192.168.56.20';
  const plan = [];
  const add = (name, scenario, entry, lead) => { if (entry) plan.push({ name, scenario, src: entry[0], dst: victim, start: entry[1] - lead }); };
  add('portscan', 'portscan', byRule('WAZUH-100110'), 8);        // network sees it a few seconds before Wazuh
  add('bruteforce', 'bruteforce', byRule('WAZUH-100120'), 30);
  add('dos', 'dos', byRule('WAZUH-100130'), 10);
  // suspicious: use the host that only triggered 100140
  const sus = [...first.entries()].find(([ip]) => wazuh.some((a) => a.source_ip === ip && a.rule_id === 'WAZUH-100140') && !wazuh.some((a) => a.source_ip === ip && a.rule_id !== 'WAZUH-100140'));
  add('suspicious', 'repeat', sus, 50);
  plan.push({ name: 'normal', scenario: 'normal', src: '192.168.56.50', dst: victim, start: Math.min(...first.values()) - 60 });
  const csvDir = path.join(RUN, 'member1', 'csv');
  const csvs = writeCsvs(csvDir, plan);
  const netFile = path.join(RUN, 'member1', 'network_alerts.jsonl');
  run('node', [path.join(M1, 'rules', 'runDetectors.js'), ...csvs.flatMap((f) => ['--csv', f]), '--out', netFile], { cwd: M1 });

  // ---- 3. backend ---------------------------------------------------------------------------------
  let backend = null;
  if (!dryRun && !external) {
    step(3, `Member 4 backend (mock mode) on port ${port}`);
    if (!fs.existsSync(path.join(M4, 'node_modules'))) { console.log('Installing backend packages (first run only) ...'); run('npm', ['install', '--silent'], { cwd: M4 }); }
    backend = spawn('node', ['src/server.js'], { cwd: M4, env: { ...process.env, PORT: port, INGEST_API_KEY: ingestKey, DATA_MODE: 'mock', NODE_ENV: 'development', ...(blockAt ? { AUTO_BLOCK_THRESHOLD: blockAt, AUTO_MARK_THRESHOLD: String(Math.min(61, Number(blockAt) - 1)) } : {}) }, stdio: ['ignore', fs.openSync(path.join(RUN, 'backend.log'), 'w'), 'inherit'] });
    await waitForBackend(apiUrl);
    console.log('backend is up');
  } else if (!dryRun) {
    step(3, `Using the backend already running at ${apiUrl}`);
  }

  let code = 0;
  try {
    // ---- 4. pipeline ------------------------------------------------------------------------------
    step(4, 'Member 3 analytics -> translate -> send to the backend');
    const pArgs = [path.join(__dirname, 'pipeline.js'), '--network', netFile, '--wazuh', path.join(m2out, 'wazuh_alerts.jsonl'), '--responses', path.join(m2out, 'wazuh_responses.jsonl'),
      '--api', apiUrl, '--key', ingestKey, ...csvs.flatMap((f) => ['--csv', f]), '--out', path.join(INTEG, 'test-results')];
    if (dryRun) pArgs.push('--dry-run');
    const p = spawnSync('node', pArgs, { stdio: 'inherit', env: { ...process.env, ...(blockAt ? { BLOCK_THRESHOLD: blockAt } : {}) } });
    if (p.status !== 0) code = p.status || 1;

    // ---- 5. verify --------------------------------------------------------------------------------
    if (!dryRun) {
      step(5, 'Verify through the backend API (what the dashboard sees)');
      const v = spawnSync('node', [path.join(__dirname, 'verify.js'), '--api', apiUrl, '--wazuh', path.join(m2out, 'wazuh_alerts.jsonl'), '--out', path.join(INTEG, 'test-results')], { stdio: 'inherit' });
      if (v.status !== 0) code = v.status || 1;
    }
  } finally {
    if (backend && !keep) backend.kill();
    else if (backend) console.log(`\nBackend left running on ${apiUrl} (pid ${backend.pid}). Dashboard: cd member5-dashboard && API_PROXY=http://localhost:${port} VITE_DATA_MODE=api npm run dev`);
  }
  console.log(code === 0 ? '\nDEMO COMPLETE' : '\nDEMO FINISHED WITH PROBLEMS (see above)');
  process.exit(code);
}

main().catch((e) => { console.error(e.message); process.exit(1); });
