'use strict';
/**
 * FILE: integration/scripts/common.js
 * LANGUAGE: Node.js (no extra packages; needs Node 18+ for the built-in fetch)
 *
 * WHAT IT DOES
 * Small helpers shared by every integration script: where each member's files live, which addresses the
 * servers use, how to read a .jsonl file, and how to call an HTTP API. Nothing here changes anything.
 *
 * THE CHAIN THE INTEGRATION SCRIPTS CONNECT
 *   Member 1  member1-network-detection/output/network_alerts.jsonl      (network alerts, shared format)
 *   Member 2  member2-wazuh-response/output/wazuh_alerts.jsonl           (Wazuh alerts, shared format)
 *             member2-wazuh-response/output/wazuh_responses.jsonl        (block / unblock events)
 *        |  feedAnalytics.js   POST /alerts and /responses
 *        v
 *   Member 3  member3-analytics-evaluation  API on :3000                 (classify, correlate, score, incidents)
 *        |  bridgeToBackend.js converts Member 3's incident format into Member 4's ingest format
 *        v
 *   Member 4  member4-backend  API on :4000/api                          (database, RBAC, response, audit log)
 *        |  verifyBackend.js   checks the result through the same API the dashboard uses
 *        v
 *   Member 5  member5-dashboard on :5173  (run with VITE_DATA_MODE=api)
 *
 * ADDRESSES can be changed with environment variables:
 *   ANALYTICS_URL (default http://localhost:3000)   BACKEND_URL (default http://localhost:4000/api)
 *   INGEST_KEY    (default dev-ingest-key, must equal INGEST_API_KEY in member4-backend/.env)
 */
const fs = require('fs');
const path = require('path');

// The repository root (the folder that contains integration/, member1-.../, member2-.../ and so on).
const ROOT = path.join(__dirname, '..', '..');

const PATHS = {
  m1Real: path.join(ROOT, 'member1-network-detection', 'output', 'network_alerts.jsonl'),      // written by runDetectors.js
  m1Sample: path.join(ROOT, 'member1-network-detection', 'output', 'sample_network_alerts.jsonl'),
  m2Real: path.join(ROOT, 'member2-wazuh-response', 'output', 'wazuh_alerts.jsonl'),           // written by wazuhIngest.js
  m2RealResponses: path.join(ROOT, 'member2-wazuh-response', 'output', 'wazuh_responses.jsonl'),
  m2Sim: path.join(ROOT, 'member2-wazuh-response', 'output', 'simulated', 'wazuh_alerts.jsonl'), // written by npm run simulate
  m2SimResponses: path.join(ROOT, 'member2-wazuh-response', 'output', 'simulated', 'wazuh_responses.jsonl'),
  demoNetwork: path.join(ROOT, 'integration', 'demo', 'demo_network_alerts.jsonl'),            // written by makeDemoData.js
  contract: path.join(ROOT, 'shared', 'contracts', 'detection-alert.json'),
  results: path.join(ROOT, 'integration', 'test-results'),
  m2Folder: path.join(ROOT, 'member2-wazuh-response'),
  m3Server: path.join(ROOT, 'member3-analytics-evaluation', 'output', 'server.js'),
  m3Folder: path.join(ROOT, 'member3-analytics-evaluation'),
  m4Server: path.join(ROOT, 'member4-backend', 'src', 'server.js'),
  m4Folder: path.join(ROOT, 'member4-backend'),
};

const URLS = {
  analytics: (process.env.ANALYTICS_URL || 'http://localhost:3000').replace(/\/+$/, ''),
  backend: (process.env.BACKEND_URL || 'http://localhost:4000/api').replace(/\/+$/, ''),
  ingestKey: process.env.INGEST_KEY || 'dev-ingest-key',
};

// Demo accounts that member4-backend creates in its mock mode (see member4-backend/README.md).
const ACCOUNTS = {
  admin: { email: 'admin@ids.lab', password: 'LabDemo#2026' },
  analyst: { email: 'analyst@ids.lab', password: 'LabDemo#2026' },
  viewer: { email: 'viewer@ids.lab', password: 'LabDemo#2026' },
};

/** Reads a .jsonl file (one JSON object per line) into an array. Throws a clear error if it is missing. */
function readJsonl(file) {
  if (!fs.existsSync(file)) throw new Error('File not found: ' + file);
  return fs.readFileSync(file, 'utf8').split('\n').map((l) => l.trim()).filter(Boolean).map((l, i) => {
    try { return JSON.parse(l); } catch (e) { throw new Error(file + ' line ' + (i + 1) + ' is not valid JSON'); }
  });
}

/** Returns the first file in the list that exists, or null. */
const firstExisting = (files) => files.find((f) => fs.existsSync(f)) || null;

/**
 * Calls an HTTP API and always returns { status, ok, json, text } instead of throwing on HTTP errors.
 * (Network problems, such as "server not running", still throw.)
 */
async function http(method, url, options) {
  const o = options || {};
  const res = await fetch(url, {
    method,
    headers: Object.assign({ 'Content-Type': 'application/json' }, o.headers || {}),
    body: o.body === undefined ? undefined : JSON.stringify(o.body),
    signal: AbortSignal.timeout(o.timeoutMs || 15000),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch (e) { /* not JSON */ }
  return { status: res.status, ok: res.ok, json, text };
}

/** Waits until a URL answers with HTTP 200 (used after starting a server). Returns true/false. */
async function waitFor(url, seconds) {
  const until = Date.now() + (seconds || 30) * 1000;
  while (Date.now() < until) {
    try { if ((await http('GET', url, { timeoutMs: 2000 })).ok) return true; } catch (e) { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}

const isoNow = () => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');

/** Console helpers so every script prints in the same style. */
const say = {
  step: (n, title) => console.log('\n=== Step ' + n + ': ' + title + ' ==='),
  ok: (msg) => console.log('  PASS  ' + msg),
  bad: (msg) => console.log('  FAIL  ' + msg),
  info: (msg) => console.log('  ' + msg),
};

module.exports = { ROOT, PATHS, URLS, ACCOUNTS, readJsonl, firstExisting, http, waitFor, isoNow, say };
