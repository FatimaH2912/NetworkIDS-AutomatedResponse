'use strict';
/**
 * FILE: blocklist/blocklistManager.js
 * LANGUAGE: Node.js (no extra packages needed)
 *
 * WHAT IT DOES
 * This is the project's "controlled blocklist and response tracking" component (Member 2).
 *   1. It keeps a record (blocklist/blocklist.json) of every attacker IP and what happened to it:
 *        status  = suspicious | blocked | unblocked | expired | failed
 *        plus: reason, who did it, when it expires, which agents, and a full history list.
 *      Member 4 can read the history as audit-log data.
 *   2. It can BLOCK / UNBLOCK an IP manually by asking the Wazuh server to run the Active Response
 *      script (active-response/ids-block-ip.js) on the test VM.
 *   3. It EXPIRES old blocks (removes blocks whose time is up).
 *   4. SAFETY: it refuses to block public IPs or protected IPs (see config.js).
 *
 * Automatic blocks happen without this file: Wazuh runs the response itself when a rule fires.
 * ingestion/wazuhIngest.js then calls registerBlock()/registerUnblock() here to keep the record up to date.
 *
 * COMMAND-LINE USE (from the member2-wazuh-response folder):
 *   node blocklist/blocklistManager.js list
 *   node blocklist/blocklistManager.js status 192.168.56.30
 *   node blocklist/blocklistManager.js suspicious 192.168.56.30 --reason "port scan seen"
 *   WAZUH_API_PASSWORD=xxxx node blocklist/blocklistManager.js block 192.168.56.30 --ttl 600 --agents 001
 *   WAZUH_API_PASSWORD=xxxx node blocklist/blocklistManager.js unblock 192.168.56.30
 *   node blocklist/blocklistManager.js expire
 *   Add --dry-run to block / unblock / expire to test without contacting Wazuh.
 */
const fs = require('fs');
const net = require('net');
const https = require('https');
const path = require('path');

// Where the record is stored. Tests override this with the IDS_BLOCKLIST_STATE environment variable.
const STATE_PATH = process.env.IDS_BLOCKLIST_STATE || path.join(__dirname, 'blocklist.json');

// ====================================================================================
// Small helpers
// ====================================================================================

/** Date -> "2026-12-01T10:15:30Z" (UTC, no milliseconds), the timestamp style used across the project. */
const iso = (d) => d.toISOString().replace(/\.\d{3}Z$/, 'Z');
const nowIso = () => iso(new Date());

/** Returns a fresh copy of the settings from config.js (a copy so tests/callers can edit it safely). */
function loadConfig() {
  return JSON.parse(JSON.stringify(require('./config')));
}

/** Reads the record file; returns {} if it does not exist yet. */
function loadState(file) {
  const p = file || STATE_PATH;
  return fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, 'utf8')) : {};
}

/** Writes the record file safely (write a temp file first, then rename, so it can never be half-written). */
function saveState(state, file) {
  const p = file || STATE_PATH;
  fs.writeFileSync(p + '.tmp', JSON.stringify(state, null, 2));
  fs.renameSync(p + '.tmp', p);
}

/** "192.168.1.5" -> a single number, so we can compare it with a network range. */
const ipToInt = (ip) => ip.split('.').reduce((acc, octet) => (acc * 256) + Number(octet), 0);

/** True if the IPv4 address is inside a CIDR range such as "192.168.0.0/16". */
function inCidr(ip, cidr) {
  const [base, bitsText] = cidr.split('/');
  const bits = Number(bitsText);
  const mask = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0;
  return ((ipToInt(ip) & mask) >>> 0) === ((ipToInt(base) & mask) >>> 0);
}

/** True for any syntactically valid IPv4 or IPv6 address. */
const validIp = (ip) => net.isIP(ip) !== 0;

/**
 * SAFETY CHECK. Returns { ok, reason }.
 * An IP may only be blocked if it is a valid IPv4 address, is not protected,
 * and is inside one of the designated test networks.
 */
function checkAllowed(ip, cfg) {
  if (!validIp(ip)) return { ok: false, reason: 'invalid IP address' };
  if (cfg.protected_ips.includes(ip)) return { ok: false, reason: 'IP is protected' };
  if (!net.isIPv4(ip) || !cfg.test_networks.some((n) => inCidr(ip, n))) {
    return { ok: false, reason: 'IP is outside the designated test networks' };
  }
  return { ok: true, reason: 'ok' };
}

/** Gets (or creates) the record for one IP. */
function getEntry(state, ip) {
  if (!state[ip]) {
    state[ip] = {
      ip, status: 'none', reason: '', actor: '',
      created_at: nowIso(), updated_at: nowIso(), expires_at: null,
      agents: [], history: [],
    };
  }
  return state[ip];
}

/** Adds one line to an IP's history (this is the audit trail) and updates its "last changed" time. */
function record(entry, action, actor, note) {
  const ts = nowIso();
  entry.history.push({ timestamp: ts, action, actor, note });
  entry.updated_at = ts;
}

// ====================================================================================
// Record-keeping only (these do NOT contact Wazuh). Also used by ingestion/wazuhIngest.js
// ====================================================================================

/** Marks an IP as suspicious. Does not downgrade an IP that is currently blocked. */
function markSuspicious(ip, reason, actor, statePath) {
  if (!validIp(ip)) return null;
  const state = loadState(statePath);
  const e = getEntry(state, ip);
  if (['none', 'unblocked', 'expired', 'failed'].includes(e.status)) {
    e.status = 'suspicious';
    e.reason = reason || e.reason;
    e.actor = actor || 'system';
  }
  record(e, 'mark_suspicious', actor || 'system', reason || '');
  saveState(state, statePath);
  return e;
}

/** Records that a block IS NOW IN PLACE for ttlSeconds (does not run anything itself). */
function registerBlock(ip, ttlSeconds, reason, actor, agents, statePath) {
  if (!validIp(ip)) return null;
  const state = loadState(statePath);
  const e = getEntry(state, ip);
  e.status = 'blocked';
  e.reason = reason || e.reason;
  e.actor = actor || 'system';
  e.agents = Array.from(new Set(e.agents.concat(agents || [])));
  e.expires_at = ttlSeconds ? iso(new Date(Date.now() + ttlSeconds * 1000)) : null;
  record(e, 'block', e.actor, reason || '');
  saveState(state, statePath);
  return e;
}

/** Records that a block was removed (status 'unblocked'), ran out ('expired') or could not be applied ('failed'). */
function registerUnblock(ip, actor, note, status, statePath) {
  if (!validIp(ip)) return null;
  const state = loadState(statePath);
  const e = getEntry(state, ip);
  e.status = status || 'unblocked';
  e.expires_at = null;
  record(e, e.status === 'unblocked' ? 'unblock' : e.status, actor || 'system', note || '');
  saveState(state, statePath);
  return e;
}

// ====================================================================================
// Talking to the Wazuh server API (only used for MANUAL block / unblock)
// ====================================================================================

/** Sends one HTTPS request to the Wazuh API and resolves with the response text. */
function apiRequest(cfg, method, apiPath, body, authHeader) {
  const a = cfg.wazuh_api;
  const url = new URL(a.url.replace(/\/$/, '') + apiPath);
  const data = body ? JSON.stringify(body) : null;
  const headers = { 'Content-Type': 'application/json' };
  if (authHeader) headers.Authorization = authHeader;
  if (data) headers['Content-Length'] = Buffer.byteLength(data);

  return new Promise((resolve, reject) => {
    const req = https.request({
      hostname: url.hostname, port: url.port || 443, path: url.pathname + url.search, method, headers,
      rejectUnauthorized: !!a.verify_tls, timeout: 15000,
    }, (res) => {
      let out = '';
      res.on('data', (chunk) => { out += chunk; });
      res.on('end', () => (res.statusCode >= 200 && res.statusCode < 300
        ? resolve(out)
        : reject(new Error('HTTP ' + res.statusCode + ' ' + out.slice(0, 200)))));
    });
    req.on('timeout', () => req.destroy(new Error('request timed out')));
    req.on('error', reject);
    if (data) req.write(data);
    req.end();
  });
}

/** Logs in to the Wazuh API (password comes from an environment variable) and returns a login token. */
async function getToken(cfg) {
  const a = cfg.wazuh_api;
  const password = process.env[a.password_env] || '';
  if (!password) throw new Error('Set the ' + a.password_env + ' environment variable first');
  const basic = 'Basic ' + Buffer.from(a.user + ':' + password).toString('base64');
  return (await apiRequest(cfg, 'POST', '/security/user/authenticate?raw=true', null, basic)).trim();
}

/**
 * Asks Wazuh to run our response script on the given agents.
 * del=false -> "add" (block), del=true -> the script receives "delete" (unblock).
 */
async function sendActiveResponse(cfg, ip, agents, del) {
  const token = await getToken(cfg);
  const body = {
    command: cfg.wazuh_api.ar_command,
    arguments: del ? ['delete'] : ['-'],
    alert: { data: { srcip: ip } },
  };
  return apiRequest(cfg, 'PUT', '/active-response?agents_list=' + agents.join(','), body, 'Bearer ' + token);
}

// ====================================================================================
// Actions that actually change something on the test VMs
// ====================================================================================

/** Blocks an IP for opts.ttl seconds. Returns { ok, message }. Always checks the safety rules first. */
async function block(ip, opts) {
  opts = opts || {};
  const cfg = opts.cfg || loadConfig();
  const allowed = checkAllowed(ip, cfg);
  if (!allowed.ok) return { ok: false, message: 'REFUSED: ' + allowed.reason };

  const ttl = opts.ttl || cfg.default_ttl_seconds;
  const agents = opts.agents || cfg.default_agent_ids;
  if (opts.dryRun) {
    return { ok: true, message: 'DRY RUN: would block ' + ip + ' on agents ' + agents.join(',') + ' for ' + ttl + 's' };
  }
  try {
    await sendActiveResponse(cfg, ip, agents, false);
  } catch (err) {
    registerUnblock(ip, opts.actor || 'analyst', 'block failed: ' + err.message, 'failed', opts.statePath);
    return { ok: false, message: 'FAILED: ' + err.message };
  }
  registerBlock(ip, ttl, opts.reason || 'manual block', opts.actor || 'analyst', agents, opts.statePath);
  return { ok: true, message: 'Blocked ' + ip + ' on agents ' + agents.join(',') + ' for ' + ttl + 's' };
}

/** Removes a block early. Returns { ok, message }. */
async function unblock(ip, opts) {
  opts = opts || {};
  const cfg = opts.cfg || loadConfig();
  if (!validIp(ip)) return { ok: false, message: 'REFUSED: invalid IP address' };

  const known = loadState(opts.statePath)[ip];
  const agents = opts.agents || (known && known.agents.length ? known.agents : cfg.default_agent_ids);
  if (opts.dryRun) return { ok: true, message: 'DRY RUN: would unblock ' + ip + ' on agents ' + agents.join(',') };
  try {
    await sendActiveResponse(cfg, ip, agents, true);
  } catch (err) {
    return { ok: false, message: 'FAILED: ' + err.message };
  }
  registerUnblock(ip, opts.actor || 'analyst', 'unblocked on agents ' + agents.join(','), opts.status || 'unblocked', opts.statePath);
  return { ok: true, message: 'Unblocked ' + ip + ' on agents ' + agents.join(',') };
}

/** Unblocks every IP whose block time is up. Returns a list of result messages. */
async function expire(opts) {
  opts = opts || {};
  const out = [];
  const state = loadState(opts.statePath);
  for (const ip of Object.keys(state)) {
    const e = state[ip];
    if (e.status === 'blocked' && e.expires_at && new Date(e.expires_at) <= new Date()) {
      const r = await unblock(ip, Object.assign({}, opts, { actor: 'system', status: 'expired' }));
      out.push(ip + ': ' + r.message);
    }
  }
  return out;
}

// ====================================================================================
// Command-line interface
// ====================================================================================

/** Splits command-line words into flags (--name value) and positional words. */
function parseArgs(argv) {
  const flags = {};
  const pos = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--dry-run') flags.dryRun = true;
    else if (argv[i].startsWith('--')) { flags[argv[i].slice(2)] = argv[i + 1]; i++; }
    else pos.push(argv[i]);
  }
  return { flags, pos };
}

async function main() {
  const { flags, pos } = parseArgs(process.argv.slice(2));
  const cmd = pos[0];
  const ip = pos[1];
  const agents = flags.agents ? flags.agents.split(',') : undefined;

  if (cmd === 'list') {
    const state = loadState();
    Object.keys(state).sort().forEach((k) => {
      console.log(k.padEnd(16), state[k].status.padEnd(11), 'expires=' + state[k].expires_at, 'reason=' + state[k].reason);
    });
  } else if (cmd === 'suspicious') {
    console.log(markSuspicious(ip, flags.reason || '', 'analyst') ? 'Marked suspicious' : 'Invalid IP');
  } else if (cmd === 'block') {
    const r = await block(ip, { ttl: flags.ttl ? Number(flags.ttl) : undefined, reason: flags.reason, agents, dryRun: flags.dryRun });
    console.log(r.message);
    process.exitCode = r.ok ? 0 : 1;
  } else if (cmd === 'unblock') {
    const r = await unblock(ip, { agents, dryRun: flags.dryRun });
    console.log(r.message);
    process.exitCode = r.ok ? 0 : 1;
  } else if (cmd === 'expire') {
    const lines = await expire({ dryRun: flags.dryRun });
    console.log(lines.length ? lines.join('\n') : 'Nothing to expire');
  } else if (cmd === 'status') {
    console.log(JSON.stringify(loadState()[ip] || { ip, status: 'none' }, null, 2));
  } else {
    console.log('Usage: node blocklistManager.js list | status <ip> | suspicious <ip> | block <ip> | unblock <ip> | expire  [--dry-run]');
  }
}

// Exported so ingestion/wazuhIngest.js and the tests can reuse these functions.
module.exports = { loadConfig, loadState, saveState, checkAllowed, markSuspicious, registerBlock, registerUnblock, block, unblock, expire };

// Run main() only when this file is started directly (not when another file require()s it).
if (require.main === module) main();
