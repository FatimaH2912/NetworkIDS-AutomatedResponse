'use strict';
/**
 * FILE: ingestion/wazuhIngest.js
 * LANGUAGE: Node.js (no extra packages needed)
 *
 * WHAT IT DOES
 * This is the bridge between Wazuh and the rest of the project (Member 2's main code deliverable).
 * Wazuh records every alert in /var/ossec/logs/alerts/alerts.json (one JSON object per line, Wazuh's own format).
 * This script reads that file and:
 *   1. keeps only the alerts that belong to our four attack types (port scan, brute force, high volume, suspicious),
 *   2. converts each one into the project's SHARED DETECTION-ALERT FORMAT:
 *        { alert_id, source: "wazuh", source_ip, target, rule_id, raw_type, evidence, timestamp }
 *      and appends it to output/wazuh_alerts.jsonl   (Members 3 and 4 read this),
 *   3. notices Wazuh's "blocked / unblocked an IP" events, saves them to output/wazuh_responses.jsonl and updates
 *      the blocklist record (blocklist/blocklistManager.js),
 *   4. marks every attacking IP as "suspicious" in the blocklist record,
 *   5. optionally POSTs each alert to the backend (--post-url) so Member 4's API can store it.
 * .jsonl = "JSON Lines": one complete JSON object per line (easy to append to and to read line by line).
 *
 * HOW TO RUN (from the member2-wazuh-response folder, on the Wazuh server):
 *   sudo node ingestion/wazuhIngest.js --follow --input /var/ossec/logs/alerts/alerts.json   (keep watching)
 *   sudo node ingestion/wazuhIngest.js --once   --input /var/ossec/logs/alerts/alerts.json   (process once, then stop)
 *   node ingestion/wazuhIngest.js --once --input tests/sample_wazuh_alerts.json --out-dir output/demo   (no Wazuh needed)
 * OPTIONS: --out-dir <folder>   --post-url http://localhost:3000/api/alerts   --no-blocklist   --from-start
 *
 * Running it twice on the same file does not create duplicates (alert_id is checked).
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const http = require('http');
const https = require('https');

// The blocklist module is optional: if it cannot be loaded, alerts are still converted.
let blocklist = null;
try { blocklist = require('../blocklist/blocklistManager'); } catch (e) { blocklist = null; }

const DEFAULT_INPUT = '/var/ossec/logs/alerts/alerts.json';
const DEFAULT_OUT_DIR = path.join(__dirname, '..', 'output');

// ---- attack-type labels ---------------------------------------------------------------------------
// raw_type values MUST match what Member 1 writes and Member 3's classifier expects.
// Wazuh rule ID -> raw_type. 100110-100140 are ours (rules/ids_project_rules.xml);
// 5712 and 5763 are Wazuh's own built-in SSH brute-force rules.
const RULE_MAP = {
  100110: 'port_scan',
  100120: 'brute_force',
  100130: 'high_volume',
  100140: 'suspicious_activity',
  5712: 'brute_force',
  5763: 'brute_force',
};
// Fallback: the <group> name inside the rule XML -> raw_type.
const GROUP_MAP = {
  ids_port_scan: 'port_scan',
  ids_brute_force: 'brute_force',
  ids_high_volume: 'high_volume',
  ids_suspicious: 'suspicious_activity',
};

// ---- rule thresholds (used to fill in the attempt counts Member 3 needs) -------------------------
// A Wazuh frequency alert does not say HOW MANY events triggered it, only that the rule's threshold was reached.
// Member 3's scoring needs counts, so we read each rule's frequency/timeframe from the rules XML (single source of
// truth) and report them as the minimum observed. If Wazuh supplies "previous_output" (the earlier matching
// log lines), the real count is used when it is higher.
function loadRuleStats() {
  const stats = {};
  try {
    const xml = fs.readFileSync(path.join(__dirname, '..', 'rules', 'ids_project_rules.xml'), 'utf8').replace(/<!--[\s\S]*?-->/g, '');
    const re = /<rule\s+([^>]*)>/g;
    let m;
    while ((m = re.exec(xml))) {
      const attrs = {};
      m[1].replace(/(\w+)="([^"]*)"/g, (_, k, v) => { attrs[k] = v; return ''; });
      if (attrs.frequency) stats[attrs.id] = { count: Number(attrs.frequency), window: Number(attrs.timeframe) };
    }
  } catch (e) { /* rules file not found: counts are simply left out */ }
  return stats;
}
const RULE_STATS = loadRuleStats();

/** Number of events behind a frequency alert: the rule threshold, or more if previous_output shows more. */
function eventCount(a, ruleId) {
  const base = (RULE_STATS[ruleId] || {}).count || 0;
  const prev = typeof a.previous_output === 'string' ? a.previous_output.split('\n').filter(Boolean).length + 1 : 0;
  return Math.max(base, prev);
}

// ---- conversion helpers ---------------------------------------------------------------------------
/** Wazuh time "2026-12-01T10:15:30.123+0000" -> project time "2026-12-01T10:15:30Z" (UTC, no milliseconds). */
function toIsoUtc(ts) {
  if (typeof ts === 'string') {
    // Wazuh writes the offset as +0000; JavaScript prefers +00:00, so insert the colon first.
    const d = new Date(ts.replace(/([+-]\d{2})(\d{2})$/, '$1:$2'));
    if (!isNaN(d)) return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
  }
  return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'); // unreadable time -> use "now"
}

/** Builds a stable alert ID from Wazuh's own alert ID (or a hash if it is missing). */
function makeId(a) {
  let base = a.id ? String(a.id) : '';
  if (!base) {
    const raw = [a.timestamp, (a.rule || {}).id, (a.data || {}).srcip].join('|');
    base = crypto.createHash('sha1').update(raw).digest('hex').slice(0, 12);
  }
  return 'WAZ-' + base;
}

/**
 * Converts ONE Wazuh alert object into the shared detection-alert format.
 * Returns null if the alert is not one of our attack types or has no attacker IP.
 */
function convert(a) {
  const rule = a.rule || {};
  const groups = rule.groups || [];

  // Decide the attack type from the rule ID, or else from the rule's group names.
  let rawType = RULE_MAP[String(rule.id)];
  if (!rawType) {
    const g = groups.find((x) => GROUP_MAP[x]);
    rawType = g ? GROUP_MAP[g] : null;
  }
  if (!rawType) return null; // not one of ours -> ignore

  const data = a.data || {};
  if (!data.srcip) return null; // no attacker IP -> cannot correlate or block, ignore

  const agent = a.agent || {};
  // "evidence" = the facts an analyst needs to understand why the alert fired.
  const evidence = {
    wazuh_rule_description: rule.description,
    wazuh_rule_level: rule.level,
    agent_id: agent.id,
    agent_name: agent.name,
    protocol: data.protocol,
    dstport: data.dstport,
    dstuser: data.dstuser,
    mitre: (rule.mitre || {}).id,
    full_log: (a.full_log || '').slice(0, 500), // the original log line, trimmed
    simulated: a.simulated ? true : undefined,  // set only by tests/simulateAttacks.js (dummy data), so it is never mistaken for real
  };
  // Counts for Member 3's classifier/scoring (names match the aliases in member3 mock-input/converters.js).
  const count = eventCount(a, String(rule.id));
  if (count) {
    evidence.connection_count = count;                       // events that triggered the rule
    evidence.window_seconds = (RULE_STATS[String(rule.id)] || {}).window; // time window of the rule
    if (rawType === 'port_scan') evidence.distinct_ports = count;       // port scan = that many different ports
    if (rawType === 'brute_force') evidence.failed_attempts = count;    // brute force = that many failed logins
    if (rawType === 'high_volume') evidence.packet_count = count;       // flood = at least that many packets
    if (rawType === 'port_scan') delete evidence.dstport;               // the last port seen is not "the" target port
  }
  // Drop empty values so the output stays tidy.
  Object.keys(evidence).forEach((k) => {
    const v = evidence[k];
    if (v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0)) delete evidence[k];
  });

  const logDestination = /\bDST=((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b/.exec(a.full_log || '');
  return {
    alert_id: makeId(a),
    source: 'wazuh',                 // tells Member 3 this came from the host side, not the network side
    source_ip: data.srcip,           // the attacker
    // Agent IP can be 127.0.0.1 on a local Windows agent; prefer the actual DST field.
    target: data.dstip || (logDestination && logDestination[1]) || agent.ip || agent.name || 'unknown',
    rule_id: 'WAZUH-' + rule.id,
    raw_type: rawType,
    evidence,
    timestamp: toIsoUtc(a.timestamp),
  };
}

/**
 * Converts a Wazuh "active response ran" alert into a response event (block or unblock).
 * Returns null for every other kind of alert.
 */
function convertResponse(a) {
  const rule = a.rule || {};
  if (!(rule.groups || []).includes('active_response')) return null;
  const desc = (rule.description || '').toLowerCase();
  // Only react to OUR response command.
  if (!desc.includes('ids-block-ip') && !(a.full_log || '').toLowerCase().includes('ids-block-ip')) return null;
  const src = (a.data || {}).srcip;
  if (!src) return null;
  const agent = a.agent || {};
  return {
    response_id: 'RSP-' + makeId(a).slice(4),
    action: desc.includes('unblock') ? 'unblock' : 'block',
    source_ip: src,
    agent_id: agent.id,
    agent_name: agent.name,
    status: 'completed',
    timestamp: toIsoUtc(a.timestamp),
  };
}

// ---- output helpers -------------------------------------------------------------------------------
/** Adds one JSON object as a new line at the end of a .jsonl file. */
function appendJson(file, obj) {
  fs.appendFileSync(file, JSON.stringify(obj) + '\n');
}

/** Sends one alert to the backend API (fire-and-forget; a failure only prints a warning). */
function postJson(url, obj) {
  try {
    const u = new URL(url);
    const body = JSON.stringify(obj);
    const req = (u.protocol === 'https:' ? https : http).request(
      {
        hostname: u.hostname, port: u.port, path: u.pathname + u.search, method: 'POST', timeout: 5000,
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
      },
      (res) => res.resume(),
    );
    req.on('error', (e) => console.error('WARN: POST failed:', e.message));
    req.write(body);
    req.end();
  } catch (e) {
    console.error('WARN: POST failed:', e.message);
  }
}

// ---- main processing ------------------------------------------------------------------------------
/** Handles ONE line from Wazuh's alerts file: response event, or attack alert, or ignore. */
function processLine(line, opts, seen) {
  line = line.trim();
  if (!line) return;
  let a;
  try { a = JSON.parse(line); } catch (e) { return; } // half-written or corrupt line -> skip

  // 1) Is it a block/unblock event from our Active Response?
  const resp = convertResponse(a);
  if (resp) {
    appendJson(path.join(opts.outDir, 'wazuh_responses.jsonl'), resp);
    if (blocklist && !opts.noBlocklist) {
      if (resp.action === 'block') {
        blocklist.registerBlock(resp.source_ip, blocklist.loadConfig().default_ttl_seconds,
          'Wazuh active response', 'wazuh', resp.agent_id ? [resp.agent_id] : []);
      } else {
        blocklist.registerUnblock(resp.source_ip, 'wazuh', 'Wazuh active response timeout/unblock');
      }
    }
    console.log('RESPONSE ' + resp.action + ' ' + resp.source_ip);
    return;
  }

  // 2) Otherwise is it one of our attack alerts?
  const alert = convert(a);
  if (!alert || seen.has(alert.alert_id)) return; // not ours, or already processed
  seen.add(alert.alert_id);
  appendJson(path.join(opts.outDir, 'wazuh_alerts.jsonl'), alert);
  if (opts.postUrl) postJson(opts.postUrl, alert);
  if (blocklist && !opts.noBlocklist) {
    blocklist.markSuspicious(alert.source_ip, alert.raw_type + ' detected by Wazuh (' + alert.rule_id + ')', 'system');
  }
  console.log('ALERT ' + alert.alert_id + ' ' + alert.raw_type + ' from ' + alert.source_ip);
}

/** Loads the IDs of alerts already written, so re-running never creates duplicates. */
function loadSeen(outDir) {
  const seen = new Set();
  const file = path.join(outDir, 'wazuh_alerts.jsonl');
  if (fs.existsSync(file)) {
    fs.readFileSync(file, 'utf8').split('\n').forEach((l) => {
      try { seen.add(JSON.parse(l).alert_id); } catch (e) { /* skip blank/bad line */ }
    });
  }
  return seen;
}

/**
 * Keeps watching the alerts file (like "tail -f"). Checks once a second for new lines.
 * Starts at the end of the file unless --from-start is given, and copes with Wazuh rotating the file.
 */
function follow(file, opts, seen) {
  let pos = opts.fromStart ? 0 : fs.statSync(file).size;
  let ino = fs.statSync(file).ino;
  let partial = ''; // holds an incomplete last line until the rest arrives
  setInterval(() => {
    let st;
    try { st = fs.statSync(file); } catch (e) { return; }
    if (st.ino !== ino || st.size < pos) { ino = st.ino; pos = 0; partial = ''; } // file was rotated: start over
    if (st.size > pos) {
      const fd = fs.openSync(file, 'r');
      const buf = Buffer.alloc(st.size - pos);
      fs.readSync(fd, buf, 0, buf.length, pos);
      fs.closeSync(fd);
      pos = st.size;
      const lines = (partial + buf.toString('utf8')).split('\n');
      partial = lines.pop();
      lines.forEach((l) => processLine(l, opts, seen));
    }
  }, 1000);
}

/** Reads the command-line options and starts either --once or --follow mode. */
function main() {
  const argv = process.argv.slice(2);
  const get = (name, def) => { const i = argv.indexOf(name); return i !== -1 ? argv[i + 1] : def; };
  const opts = {
    input: get('--input', DEFAULT_INPUT),
    outDir: get('--out-dir', DEFAULT_OUT_DIR),
    postUrl: get('--post-url', null),
    noBlocklist: argv.includes('--no-blocklist'),
    fromStart: argv.includes('--from-start'),
  };
  fs.mkdirSync(opts.outDir, { recursive: true });
  const seen = loadSeen(opts.outDir);

  if (argv.includes('--follow')) {
    console.log('Watching ' + opts.input + ' ... (press Ctrl+C to stop)');
    follow(opts.input, opts, seen);
  } else {
    fs.readFileSync(opts.input, 'utf8').split('\n').forEach((l) => processLine(l, opts, seen));
  }
}

module.exports = { convert, convertResponse, toIsoUtc, processLine }; // exported for tests/member2.test.js
if (require.main === module) main();
