#!/usr/bin/env node
'use strict';
/**
 * FILE: integration/scripts/feedAnalytics.js
 * LANGUAGE: Node.js
 *
 * WHAT IT DOES
 * Sends the alerts from Member 1 and Member 2 to Member 3's analytics API (default http://localhost:3000):
 *   1. POST /alerts?format=auto   all network + Wazuh alerts   -> Member 3 classifies, correlates, scores, and
 *                                                                 (if risk >= 81 and targets are designated) REQUESTS a block
 *   2. POST /responses            Member 2's block/unblock reports -> Member 3 marks the blocklist entry active/removed
 * Order matters: alerts first (so blocks are "requested"), responses second (so they become "active").
 *
 * Options:   --network <file>  --wazuh <file>  --responses <file>   (defaults: see pickInputs)
 *            --simulated       use Member 2's simulated output and the demo network alerts
 *
 * Exports feed() so runEndToEnd.js and selfCheck.js can call it directly.
 */
const fs = require('fs');
const { PATHS, URLS, readJsonl, firstExisting, http, say } = require('./common');

/** Decides which files to send. `simulated` forces the simulated/demo files. */
function pickInputs(opts) {
  const o = opts || {};
  const network = o.network || (o.simulated ? firstExisting([PATHS.demoNetwork]) : firstExisting([PATHS.m1Real, PATHS.demoNetwork, PATHS.m1Sample]));
  const wazuh = o.wazuh || (o.simulated ? firstExisting([PATHS.m2Sim]) : firstExisting([PATHS.m2Real, PATHS.m2Sim]));
  const responses = o.responses || (o.simulated ? firstExisting([PATHS.m2SimResponses]) : firstExisting([PATHS.m2RealResponses, PATHS.m2SimResponses]));
  return { network, wazuh, responses };
}

async function feed(opts) {
  const base = (opts && opts.analyticsUrl) || URLS.analytics;
  const headers = process.env.API_KEY ? { 'x-api-key': process.env.API_KEY } : {};   // only if Member 3 set API_KEY
  const inputs = pickInputs(opts);
  const summary = { inputs, alerts_sent: 0, accepted: 0, rejected: 0, responses_sent: 0 };

  const alerts = [];
  for (const f of [inputs.network, inputs.wazuh]) if (f && fs.existsSync(f)) alerts.push(...readJsonl(f));
  if (!alerts.length) throw new Error('No alerts found to send (run Member 1/Member 2 or makeDemoData.js first).');
  alerts.sort((a, b) => String(a.timestamp).localeCompare(String(b.timestamp)));      // oldest first = realistic order

  const res = await http('POST', base + '/alerts?format=auto', { body: alerts, headers });
  summary.alerts_sent = alerts.length;
  summary.accepted = res.json ? res.json.accepted : 0;
  summary.rejected = res.json && res.json.rejected ? res.json.rejected.length : 0;
  summary.rejected_detail = res.json && res.json.rejected ? res.json.rejected.slice(0, 5) : [];
  if (!res.json || res.status >= 400 && !summary.accepted) throw new Error('Member 3 rejected the alerts (HTTP ' + res.status + '): ' + res.text.slice(0, 300));

  if (inputs.responses && fs.existsSync(inputs.responses)) {
    const responses = readJsonl(inputs.responses);
    const r2 = await http('POST', base + '/responses', { body: responses, headers });
    summary.responses_sent = responses.length;
    summary.responses_result = r2.json;
  }
  return summary;
}

module.exports = { feed, pickInputs };

if (require.main === module) {
  const a = process.argv.slice(2);
  const get = (k) => { const i = a.indexOf(k); return i >= 0 ? a[i + 1] : undefined; };
  feed({ network: get('--network'), wazuh: get('--wazuh'), responses: get('--responses'), simulated: a.includes('--simulated') })
    .then((s) => { say.ok(s.accepted + '/' + s.alerts_sent + ' alerts accepted by Member 3, ' + s.rejected + ' rejected, ' + s.responses_sent + ' responses sent'); if (s.rejected) console.log(s.rejected_detail); })
    .catch((e) => { say.bad(e.message + '\n  (Is Member 3 running?  cd member3-analytics-evaluation && npm install && npm start)'); process.exit(1); });
}
