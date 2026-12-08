#!/usr/bin/env node
'use strict';
/**
 * FILE: integration/scripts/runEndToEnd.js
 * LANGUAGE: Node.js
 *
 * WHAT IT DOES
 * Runs the WHOLE project from alerts to audit log in one command, against the REAL Member 3 and Member 4 servers:
 *   1. (--simulate)       Member 2: generate simulated Wazuh alerts/responses   (cd member2-wazuh-response && npm run simulate)
 *   2. (--demo-data)      make dummy network alerts that match them             (makeDemoData.js)
 *   3.                    check every alert file against the shared contract    (checkContracts.js)
 *   4. (--start-servers)  start Member 3 on :3000 and Member 4 on :4000          (needs `npm install` done in both folders)
 *   5.                    feed Member 3  ->  bridge to Member 4                  (feedAnalytics.js, bridgeToBackend.js)
 *   6.                    verify through the backend API                         (verifyBackend.js)
 *   7.                    write integration/test-results/latest_run.json and latest_run.md  (paste into the report)
 *
 * Flags:  --simulate  --demo-data  --start-servers  --keep-running (leave servers up for the dashboard)  --real (use real M1/M2 output, not simulated)
 * Typical full demo with no VMs:   node integration/scripts/runEndToEnd.js --simulate --demo-data --start-servers --keep-running
 * If the servers are already running in other terminals, leave out --start-servers.
 */
const fs = require('fs');
const path = require('path');
const { spawn, spawnSync } = require('child_process');
const { PATHS, URLS, waitFor, say, isoNow } = require('./common');
const { checkFile } = require('./checkContracts');
const { feed } = require('./feedAnalytics');
const { bridge } = require('./bridgeToBackend');
const { verify } = require('./verifyBackend');

const flags = new Set(process.argv.slice(2));
const children = [];

/** Starts a server as a background child process and remembers it so we can stop it later. */
function startServer(name, folder, file, env) {
  if (!fs.existsSync(path.join(folder, 'node_modules'))) {
    throw new Error(name + ': run "npm install" in ' + path.relative(process.cwd(), folder) + ' first (needs internet, one time).');
  }
  const child = spawn(process.execPath, [file], { cwd: folder, env: Object.assign({}, process.env, env), stdio: ['ignore', 'pipe', 'pipe'] });
  child.stdout.on('data', (d) => process.env.IDS_VERBOSE && process.stdout.write('[' + name + '] ' + d));
  child.stderr.on('data', (d) => process.stderr.write('[' + name + '] ' + d));
  children.push(child);
  return child;
}
const stopAll = () => children.forEach((c) => { try { c.kill(); } catch (e) { /* already gone */ } });

async function main() {
  const simulated = !flags.has('--real');
  const report = { started: isoNow(), mode: simulated ? 'simulated data (no VMs)' : 'real Member 1 / Member 2 output', steps: [] };
  const step = (n, title, ok, detail) => { report.steps.push({ n, title, ok, detail }); say.step(n, title); (ok ? say.ok : say.bad)(detail); if (!ok) throw new Error('Stopped at step ' + n + ': ' + detail); };

  if (flags.has('--simulate')) {
    const r = spawnSync(process.execPath, ['tests/simulateAttacks.js'], { cwd: PATHS.m2Folder, encoding: 'utf8' });
    step(1, 'Member 2 simulated Wazuh alerts', r.status === 0, r.status === 0 ? 'simulation finished' : (r.stderr || r.stdout).slice(0, 300));
  }
  if (flags.has('--demo-data')) {
    const r = spawnSync(process.execPath, [path.join(__dirname, 'makeDemoData.js')], { encoding: 'utf8' });
    step(2, 'Dummy network alerts (Member 1 side)', r.status === 0, (r.stdout + r.stderr).trim().replace(/^\s*PASS\s+/, ''));
  }

  const files = simulated ? [PATHS.demoNetwork, PATHS.m2Sim] : [PATHS.m1Real, PATHS.m2Real];
  const results = files.map((f) => fs.existsSync(f) ? checkFile(f) : { file: f, count: 0, problems: [{ issues: ['file not found'] }] });
  step(3, 'Shared-contract check', results.every((r) => !r.problems.length), results.map((r) => path.basename(r.file) + ': ' + r.count + ' alerts, ' + r.problems.length + ' problems').join('; '));

  if (flags.has('--start-servers')) {
    startServer('member3', PATHS.m3Folder, 'output/server.js', { PORT: '3000' });
    startServer('member4', PATHS.m4Folder, 'src/server.js', { PORT: '4000', INGEST_API_KEY: URLS.ingestKey });
  }
  const up3 = await waitFor(URLS.analytics + '/health', 30);
  const up4 = await waitFor(URLS.backend + '/health', 30);
  step(4, 'Servers reachable', up3 && up4, 'Member 3 ' + (up3 ? 'up' : 'DOWN') + ' at ' + URLS.analytics + ', Member 4 ' + (up4 ? 'up' : 'DOWN') + ' at ' + URLS.backend);

  const f = await feed({ simulated });
  step(5, 'Alerts sent to Member 3', f.accepted > 0 && f.rejected === 0, f.accepted + '/' + f.alerts_sent + ' accepted, ' + f.rejected + ' rejected, ' + f.responses_sent + ' Wazuh responses sent');

  const b = await bridge({ simulated });
  report.bridge = b;
  step(6, 'Incidents sent to Member 4 (backend)', b.incidents.length > 0 && b.errors.length === 0,
    b.incidents.map((i) => i.src + ' ' + i.type + ' ' + i.score + ' -> ' + i.code + (i.auto_response ? ' [auto-response]' : '')).join('; ') + (b.errors.length ? ' | ERRORS: ' + JSON.stringify(b.errors) : ''));

  const v = await verify();
  report.checks = v.checks;
  say.step(7, 'Verification through the backend API');
  v.checks.forEach((c) => (c.pass ? say.ok : say.bad)(c.name + (c.detail ? '  [' + c.detail + ']' : '')));
  report.passed = v.passed; report.failed = v.failed; report.finished = isoNow();

  fs.mkdirSync(PATHS.results, { recursive: true });
  fs.writeFileSync(path.join(PATHS.results, 'latest_run.json'), JSON.stringify(report, null, 2));
  const md = ['# Latest end-to-end run', '', 'Run: ' + report.started + '  |  Data: ' + report.mode, '', '| Check | Result | Detail |', '|---|---|---|']
    .concat(v.checks.map((c) => '| ' + c.name + ' | ' + (c.pass ? 'PASS' : 'FAIL') + ' | ' + String(c.detail).replace(/\|/g, '/') + ' |'))
    .concat(['', v.passed + ' passed, ' + v.failed + ' failed.', simulated ? '\nNote: input data is SIMULATED (no VMs); say so in the report.' : '']);
  fs.writeFileSync(path.join(PATHS.results, 'latest_run.md'), md.join('\n') + '\n');
  console.log('\n' + v.passed + ' passed, ' + v.failed + ' failed. Saved to integration/test-results/latest_run.md');
  return v.failed ? 1 : 0;
}

main().then((code) => {
  if (flags.has('--keep-running') && children.length) { console.log('\nServers left running. Open the dashboard now (see integration/README.md). Press Ctrl+C to stop them.'); process.on('SIGINT', () => { stopAll(); process.exit(code); }); return; }
  stopAll(); process.exit(code);
}).catch((e) => { say.bad(e.message); stopAll(); process.exit(1); });
