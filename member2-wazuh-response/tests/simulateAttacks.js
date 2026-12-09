'use strict';
/**
 * FILE: tests/simulateAttacks.js
 * LANGUAGE: Node.js (no extra packages needed, no virtual machines needed)
 *
 * WHAT IT DOES
 * Simulates the whole Member 2 pipeline with DUMMY DATA, for when the VMs are not available (or for a safe demo).
 * It plays the roles of the attacker VM, the victim VM and the Wazuh server, then runs the project's REAL code:
 *
 *   1. GENERATE  dummy log lines exactly like a real victim VM would write:
 *                firewall lines  "IDSPROBE: ... SRC=.. DST=.. PROTO=TCP SPT=.. DPT=.."   (/var/log/idsprobe.log)
 *                SSH lines       "sshd[..]: Failed password for .. from .."               (/var/log/auth.log)
 *                for 6 scenarios: normal traffic, port scan, brute force, DoS-like flood, suspicious connections,
 *                and a scan from an outside (non-lab) address.
 *   2. DECODE    each firewall line using the REAL regular expressions from decoders/ids_project_decoders.xml.
 *   3. DETECT    using the REAL thresholds (frequency / timeframe / ignore) read from rules/ids_project_rules.xml.
 *                (A simplified imitation of Wazuh's rule engine - good enough to demonstrate; not Wazuh itself.)
 *   4. RESPOND   by running the REAL active-response/ids-block-ip.js decision logic against a pretend firewall.
 *                Rules and timeout come from active-response/manager_ossec_snippet.xml.
 *   5. INGEST    every resulting Wazuh-format alert through the REAL ingestion/wazuhIngest.js, which writes the
 *                shared-format alerts, the response events and the blocklist record.
 *
 * Everything it creates is marked  "simulated": true  in the alert evidence, so dummy data can never be confused
 * with real detections in the report. Nothing here touches a network, a firewall or Wazuh.
 *
 * HOW TO RUN (from the member2-wazuh-response folder):
 *   npm run simulate                         -> results in output/simulated/
 *   node tests/simulateAttacks.js --out-dir output     -> results directly in output/ (hand these to Members 3 and 4)
 *   add  --seed 7  to get a different (but repeatable) random pattern
 *
 * FILES CREATED in the output folder:
 *   raw_logs/idsprobe.log, raw_logs/auth.log   the dummy logs (the "evidence")
 *   alerts.json                                the alerts in Wazuh's own format (what Wazuh would write)
 *   wazuh_alerts.jsonl                         shared detection-alert format  -> Members 3 and 4
 *   wazuh_responses.jsonl                      block / unblock events         -> Member 4 audit log
 *   blocklist.json                             status + history of every attacker IP
 *   active-responses.log                       what the block script decided (BLOCKED / REFUSED / UNBLOCKED)
 *   summary.txt                                a readable result summary (good for screenshots and the report)
 */
const fs = require('fs');
const path = require('path');

// ---- command-line options ---------------------------------------------------------------------------
const argv = process.argv.slice(2);
const getArg = (name, def) => { const i = argv.indexOf(name); return i !== -1 ? argv[i + 1] : def; };
const ROOT = path.join(__dirname, '..');
const OUT_DIR = path.resolve(getArg('--out-dir', path.join(ROOT, 'output', 'simulated')));
const SEED = Number(getArg('--seed', 1));

// ---- prepare the output folder ----------------------------------------------------------------------
fs.mkdirSync(path.join(OUT_DIR, 'raw_logs'), { recursive: true });
['alerts.json', 'wazuh_alerts.jsonl', 'wazuh_responses.jsonl', 'blocklist.json', 'active-responses.log', 'summary.txt',
  'raw_logs/idsprobe.log', 'raw_logs/auth.log'].forEach((f) => { try { fs.unlinkSync(path.join(OUT_DIR, f)); } catch (e) { /* none yet */ } });

// The real modules read these two variables when they load, so set them BEFORE require():
process.env.IDS_BLOCKLIST_STATE = path.join(OUT_DIR, 'blocklist.json'); // blocklist record goes in the output folder
process.env.IDS_AR_LOG = path.join(OUT_DIR, 'active-responses.log');    // block-script log goes there too
const ingest = require('../ingestion/wazuhIngest');
const ar = require('../active-response/ids-block-ip');
const bl = require('../blocklist/blocklistManager');

// ---- repeatable random numbers (same seed -> same dummy data every run) -----------------------------
function mulberry32(seed) {
  return function next() {
    seed |= 0; seed = (seed + 0x6D2B79F5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = mulberry32(SEED);
const randomPort = () => 1024 + Math.floor(rand() * 60000);

// ====================================================================================
// STEP 0: read the REAL project configuration so the simulation can never drift from it
// ====================================================================================
const stripComments = (xml) => xml.replace(/<!--[\s\S]*?-->/g, '');

/** Reads every <rule> from rules/ids_project_rules.xml: id, level, frequency, timeframe, ignore, text, groups, MITRE id. */
function loadRules() {
  const xml = stripComments(fs.readFileSync(path.join(ROOT, 'rules', 'ids_project_rules.xml'), 'utf8'));
  const rules = {};
  const re = /<rule\s+([^>]*)>([\s\S]*?)<\/rule>/g;
  let m;
  while ((m = re.exec(xml))) {
    const attrs = {};
    m[1].replace(/(\w+)="([^"]*)"/g, (_, k, v) => { attrs[k] = v; return ''; });
    const body = m[2];
    const groupText = (body.match(/<group>([\s\S]*?)<\/group>/) || [])[1] || '';
    const mitre = (body.match(/<mitre>\s*<id>([^<]+)<\/id>/) || [])[1];
    rules[attrs.id] = {
      id: attrs.id,
      level: Number(attrs.level),
      frequency: Number(attrs.frequency || 0),
      timeframe: Number(attrs.timeframe || 0),
      ignore: Number(attrs.ignore || 0),
      description: ((body.match(/<description>([\s\S]*?)<\/description>/) || [])[1] || '').trim(),
      groups: ['ids_project'].concat(groupText.split(',').map((s) => s.trim()).filter(Boolean)),
      mitre: mitre ? [mitre] : undefined,
    };
  }
  return rules;
}

/** Reads which rules trigger the block, and for how long, from active-response/manager_ossec_snippet.xml. */
function loadResponseSettings() {
  const xml = stripComments(fs.readFileSync(path.join(ROOT, 'active-response', 'manager_ossec_snippet.xml'), 'utf8'));
  return {
    ruleIds: ((xml.match(/<rules_id>([^<]+)<\/rules_id>/) || [])[1] || '').split(',').map((s) => s.trim()),
    timeoutSeconds: Number((xml.match(/<timeout>(\d+)<\/timeout>/) || [])[1] || 600),
  };
}

/** Reads the two regular expressions from decoders/ids_project_decoders.xml (addresses, ports). */
function loadDecoderRegexes() {
  const xml = stripComments(fs.readFileSync(path.join(ROOT, 'decoders', 'ids_project_decoders.xml'), 'utf8'));
  // Wazuh permits attributes such as type="pcre2" on <regex>. Read the element
  // regardless of attributes; the PCRE2 constructs used by this project are also
  // supported by JavaScript RegExp, which keeps this simulator dependency-free.
  const patterns = Array.from(xml.matchAll(/<regex\b[^>]*>([\s\S]*?)<\/regex>/g))
    .map((m) => m[1].trim())
    .filter(Boolean);
  if (!patterns.length) throw new Error('No <regex> element found in ids_project_decoders.xml');
  return patterns.map((pattern) => new RegExp(pattern.replace(/\\\.\*/g, '.*')));
}

const RULES = loadRules();
const RESPONSE = loadResponseSettings();
const DECODERS = loadDecoderRegexes();

// ====================================================================================
// STEP 1: generate dummy log lines for each scenario
// ====================================================================================
const VICTIM = { id: '001', name: 'victim-01', ip: '192.168.56.20' };   // the pretend test machine
const WAZUH_SERVER_IP = '192.168.56.10';                                // never blocked (protected)
const SIM_NOW = Math.floor(Date.now() / 1000) * 1000;                   // "now" of the simulation
const T0 = SIM_NOW - 20 * 60 * 1000;                                    // the simulation starts 20 minutes ago
const events = [];                                                       // every dummy log event, in time order later
let probeCounter = 0;

/** Builds one firewall log line, in the same format as the real iptables LOG output. */
function probeLine(src, dport) {
  return 'IDSPROBE: IN=eth0 OUT= MAC=08:00:27:aa:bb:cc:08:00:27:dd:ee:ff:08:00 SRC=' + src + ' DST=' + VICTIM.ip +
    ' LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=' + (probeCounter++ % 65535) + ' DF PROTO=TCP SPT=' + randomPort() +
    ' DPT=' + dport + ' WINDOW=64240 RES=0x00 SYN URGP=0';
}

/** "Dec  6 02:10:01" style time used by the SSH log. */
function syslogTime(t) {
  const d = new Date(t);
  const month = d.toLocaleString('en-US', { month: 'short', timeZone: 'UTC' });
  return month + ' ' + String(d.getUTCDate()).padStart(2, ' ') + ' ' + d.toISOString().slice(11, 19);
}

/** One inbound connection attempt (a SYN packet) from `src` to port `dport` at time `t`. */
function addProbe(t, src, dport) {
  events.push({ t, type: 'probe', src, line: probeLine(src, dport) });
}

/** One failed SSH login for `user` from `src` at time `t`. */
function addSshFail(t, src, user) {
  events.push({
    t, type: 'sshfail', src, user,
    line: syslogTime(t) + ' ' + VICTIM.name + ' sshd[' + (1000 + Math.floor(rand() * 8000)) + ']: Failed password for ' +
      user + ' from ' + src + ' port ' + randomPort() + ' ssh2',
  });
}

const MIN = 60 * 1000;
const scenarios = [];   // name + what we expect, used for the final summary

// Scenario 1 - NORMAL TRAFFIC (test case 1): a regular user browsing + 2 mistyped SSH passwords. Must raise NO alerts.
(function normal() {
  const src = '192.168.56.50';
  for (let i = 0; i < 60; i++) addProbe(T0 + i * 5000 + Math.floor(rand() * 2000), src, rand() < 0.7 ? 443 : 80);
  addSshFail(T0 + 60 * 1000, src, 'ali');
  addSshFail(T0 + 200 * 1000, src, 'ali');
  scenarios.push({ name: 'Normal traffic', ip: src, expect: 'no alerts (false-positive check)' });
}());

// Scenario 2 - PORT SCAN (test case 2): ports 1-40 in about 6 seconds.
(function portScan() {
  const src = '192.168.56.30';
  for (let p = 1; p <= 40; p++) addProbe(T0 + 6 * MIN + p * 150, src, p);
  scenarios.push({ name: 'Port scan', ip: src, expect: 'rule 100110, then blocked' });
}());

// Scenario 3 - BRUTE FORCE (test case 3): 10 SSH attempts, 2 seconds apart (each one = a connection + a failed login).
(function bruteForce() {
  const src = '192.168.56.31';
  for (let i = 0; i < 10; i++) {
    addProbe(T0 + 8 * MIN + i * 2000, src, 22);
    addSshFail(T0 + 8 * MIN + i * 2000 + 300, src, 'testuser');
  }
  scenarios.push({ name: 'Brute force (SSH)', ip: src, expect: 'rule 100120 (+100140), then blocked' });
}());

// Scenario 4 - HIGH VOLUME / DoS-LIKE (test case 4): 300 connection attempts to port 80 within 5 seconds.
(function flood() {
  const src = '192.168.56.32';
  for (let i = 0; i < 300; i++) addProbe(T0 + 12 * MIN + Math.floor(i * (5000 / 300)), src, 80);
  scenarios.push({ name: 'DoS-like flood', ip: src, expect: 'rule 100130, then blocked (still blocked at end)' });
}());

// Scenario 5 - SUSPICIOUS REPEATED CONNECTIONS: 6 connections to SSH, 4 seconds apart.
(function suspicious() {
  const src = '192.168.56.33';
  for (let i = 0; i < 6; i++) addProbe(T0 + 14 * MIN + i * 4000, src, 22);
  scenarios.push({ name: 'Suspicious repeated connections', ip: src, expect: 'rule 100140 only: marked suspicious, NOT blocked' });
}());

// Scenario 6 - SCAN FROM OUTSIDE THE LAB: detected, but the block script must REFUSE to block it (safety rule).
(function outsider() {
  const src = '203.0.113.9'; // reserved documentation address, stands in for "an address outside the test networks"
  for (let p = 1; p <= 30; p++) addProbe(T0 + 16 * MIN + p * 150, src, p);
  scenarios.push({ name: 'Scan from outside the lab', ip: src, expect: 'rule 100110 detected, block REFUSED (safety rule)' });
}());

events.sort((a, b) => a.t - b.t);

// ====================================================================================
// STEP 2: decode each line (the same way Wazuh's decoders would)
// ====================================================================================
/** Turns a raw log line into fields. Firewall lines use the REAL regexes from the decoder XML file. */
function decode(e) {
    if (e.type === 'probe') {
    const a = e.line.match(DECODERS[0]);   // SRC=(..) DST=(..) .. PROTO=(..) SPT=(..) DPT=(..)
    if (!a) throw new Error('Decoder regex did not match: ' + e.line);
    return { srcip: a[1], dstip: a[2], protocol: a[3], srcport: a[4], dstport: a[5] };
  }
  const m = e.line.match(/Failed password for (\S+) from (\S+) port/);
  if (!m) throw new Error('SSH line not understood: ' + e.line);
  return { srcip: m[2], dstuser: m[1] };
}
events.forEach((e) => { e.data = decode(e); });

// ====================================================================================
// STEP 3: detection - an imitation of Wazuh's frequency rules using the thresholds from the XML
// ====================================================================================
const lastFired = {};                  // remembers when each rule last fired for each source (the "ignore" setting)
const historyBySrc = {};               // all events seen so far, per source IP
const wazuhAlerts = [];                // alerts in Wazuh's own format
let alertSeq = 0;

/** Builds one alert object in the same shape Wazuh writes to alerts.json. */
function makeWazuhAlert(rule, t, data, fullLog, location, extra) {
  return Object.assign({
    timestamp: new Date(t).toISOString().replace('Z', '+0000'),
    rule: Object.assign({ level: rule.level, description: rule.description, id: rule.id, groups: rule.groups },
      rule.mitre ? { mitre: { id: rule.mitre } } : {}),
    agent: { id: VICTIM.id, name: VICTIM.name, ip: VICTIM.ip },
    manager: { name: 'wazuh-server' },
    id: Math.floor(t / 1000) + '.' + (1000 + alertSeq++),
    full_log: fullLog,
    data,
    location,
    simulated: true,                   // dummy-data marker
  }, extra || {});
}

/** Checks one new event against the four rules and returns the rules that fire. */
function evaluate(e) {
  const hist = historyBySrc[e.src] = historyBySrc[e.src] || [];
  hist.push(e);
  const fired = [];
  const within = (seconds) => hist.filter((x) => x.t > e.t - seconds * 1000);
  const fire = (rule, condition) => {
    if (!condition) return;
    const key = rule.id + '|' + e.src;
    if (lastFired[key] !== undefined && e.t - lastFired[key] < rule.ignore * 1000) return; // still in the quiet period
    lastFired[key] = e.t;
    fired.push(rule);
  };

  if (e.type === 'probe') {
    const probes = (list) => list.filter((x) => x.type === 'probe');
    const sameDport = (list) => probes(list).filter((x) => x.data.dstport === e.data.dstport);
    const r110 = RULES['100110'], r130 = RULES['100130'], r140 = RULES['100140'];
    // 100110 port scan: many DIFFERENT destination ports within the timeframe
    fire(r110, new Set(probes(within(r110.timeframe)).map((x) => x.data.dstport)).size >= r110.frequency);
    // 100130 DoS-like: many attempts to the SAME port within the timeframe
    fire(r130, sameDport(within(r130.timeframe)).length >= r130.frequency);
    // 100140 suspicious: repeated attempts to the same SENSITIVE port
    fire(r140, /^(22|23|3389|445)$/.test(e.data.dstport) && sameDport(within(r140.timeframe)).length >= r140.frequency);
  } else {
    const r120 = RULES['100120'];
    // 100120 brute force: many failed SSH logins within the timeframe
    fire(r120, within(r120.timeframe).filter((x) => x.type === 'sshfail').length >= r120.frequency);
  }
  return fired;
}

// ====================================================================================
// STEP 4: response - run the REAL block-script logic against a pretend firewall
// ====================================================================================
const pretendFirewall = new Set();     // the IPs currently "blocked" in the fake firewall
const fakeIptables = {
  has: (ip) => pretendFirewall.has(ip),
  add: (ip) => pretendFirewall.add(ip),
  del: (ip) => pretendFirewall.delete(ip),
};
const arDeps = { iptables: fakeIptables, protectedIps: ['127.0.0.1', WAZUH_SERVER_IP] };
const arMessage = (command, ip) => ({ command, parameters: { extra_args: [], alert: { data: { srcip: ip } } } });
const refusedIps = new Set();
const blockTimes = [];                 // { ip, blockedAt } so the matching unblock can be generated afterwards

/** Wazuh writes a separate alert whenever an active response runs; imitate that. */
function responseAlert(t, action, ip) {
  const rule = {
    level: 3, id: action === 'add' ? '651' : '652', groups: ['ossec', 'active_response'],
    description: action === 'add' ? 'Host Blocked by ids-block-ip Active Response' : 'Host Unblocked by ids-block-ip Active Response',
  };
  return makeWazuhAlert(rule, t, { srcip: ip }, 'active-response/bin/ids-block-ip: ' + (action === 'add' ? 'add ' : 'delete ') + ip, 'active-response');
}

// Walk through the dummy events in time order: detect, then respond.
events.forEach((e) => {
  evaluate(e).forEach((rule) => {
    const location = e.type === 'probe' ? '/var/log/idsprobe.log' : '/var/log/auth.log';
    wazuhAlerts.push(makeWazuhAlert(rule, e.t, e.data, e.line, location));

    if (RESPONSE.ruleIds.includes(rule.id)) {                       // this rule is configured to trigger a block
      const wasBlocked = pretendFirewall.has(e.src);
      const result = ar.handle(arMessage('add', e.src), arDeps);    // REAL decision logic (safety checks included)
      if (result === 'blocked' && !wasBlocked) {
        wazuhAlerts.push(responseAlert(e.t + 1000, 'add', e.src));
        blockTimes.push({ ip: e.src, blockedAt: e.t });
      } else if (result === 'refused') {
        refusedIps.add(e.src);
      }
    }
  });
});

// When the block time (from manager_ossec_snippet.xml) is over, Wazuh runs the script again with "delete".
// Only blocks that have already run out before the simulation's "now" get unblocked; the others stay blocked.
blockTimes.forEach((b) => {
  const unblockAt = b.blockedAt + RESPONSE.timeoutSeconds * 1000;
  if (unblockAt <= SIM_NOW) {
    ar.handle(arMessage('delete', b.ip), arDeps);
    wazuhAlerts.push(responseAlert(unblockAt, 'delete', b.ip));
  }
});

// ====================================================================================
// STEP 5: write the logs, then feed the alerts through the REAL ingestion code
// ====================================================================================
fs.writeFileSync(path.join(OUT_DIR, 'raw_logs', 'idsprobe.log'),
  events.filter((e) => e.type === 'probe').map((e) => e.line).join('\n') + '\n');
fs.writeFileSync(path.join(OUT_DIR, 'raw_logs', 'auth.log'),
  events.filter((e) => e.type === 'sshfail').map((e) => e.line).join('\n') + '\n');

wazuhAlerts.sort((a, b) => new Date(a.timestamp.replace('+0000', 'Z')) - new Date(b.timestamp.replace('+0000', 'Z')));
const alertLines = wazuhAlerts.map((a) => JSON.stringify(a));
fs.writeFileSync(path.join(OUT_DIR, 'alerts.json'), alertLines.join('\n') + '\n');

console.log('Simulating ' + events.length + ' dummy log events -> ' + wazuhAlerts.length + ' Wazuh alerts\n');
const seen = new Set();
alertLines.forEach((line) => ingest.processLine(line, { outDir: OUT_DIR, postUrl: null, noBlocklist: false }, seen));

// ====================================================================================
// STEP 6: summary
// ====================================================================================
const sharedAlerts = fs.readFileSync(path.join(OUT_DIR, 'wazuh_alerts.jsonl'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
const state = bl.loadState();
const countBy = (arr, key) => arr.reduce((acc, x) => { acc[x[key]] = (acc[x[key]] || 0) + 1; return acc; }, {});
const normalAlerts = sharedAlerts.filter((a) => a.source_ip === '192.168.56.50').length;

const lines = [];
lines.push('SIMULATION SUMMARY (dummy data - nothing here is a real detection)');
lines.push('===================================================================');
lines.push('Dummy log events generated : ' + events.length);
lines.push('Wazuh alerts produced      : ' + wazuhAlerts.length + ' (including block/unblock events)');
lines.push('Shared-format alerts       : ' + sharedAlerts.length + '   by type: ' + JSON.stringify(countBy(sharedAlerts, 'raw_type')));
lines.push('');
lines.push('Scenario                         Source IP        Expected');
scenarios.forEach((s) => lines.push(s.name.padEnd(32) + ' ' + s.ip.padEnd(16) + ' ' + s.expect));
lines.push('');
lines.push('Normal-traffic check (test case 1): ' + normalAlerts + ' alerts from 192.168.56.50 -> ' + (normalAlerts === 0 ? 'PASS, no false positives' : 'FAIL'));
lines.push('Safety check: block refused for ' + (Array.from(refusedIps).join(', ') || 'nobody') + ' (outside the test networks)');
lines.push('');
lines.push('Blocklist record (blocklist.json):');
Object.keys(state).sort().forEach((ip) => {
  lines.push('  ' + ip.padEnd(16) + ' ' + state[ip].status.padEnd(11) + ' ' + (state[ip].reason || ''));
});
lines.push('');
lines.push('Output folder: ' + OUT_DIR);
fs.writeFileSync(path.join(OUT_DIR, 'summary.txt'), lines.join('\n') + '\n');
console.log('\n' + lines.join('\n'));
