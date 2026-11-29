// Wazuh data from Member 2, sent machine-to-machine with the X-Ingest-Key header:
//   POST /api/ingest/wazuh/agents            agent status (enrolment, keep-alives)
//   POST /api/ingest/wazuh/alerts            host alerts that are not part of an incident
//   POST /api/ingest/wazuh/active-responses  the result of a Wazuh Active Response (block)
// Alerts that belong to an attack go through Member 3 and arrive inside a scored incident
// (POST /api/ingest/incidents, alerts with source "wazuh"); these endpoints cover the rest.
//
// Backend only: the dashboard's demo mode doesn't need it, so it lives outside the shared
// files (services.js and friends), which must stay identical to member5-dashboard/shared.
import { WAZUH_AGENT_STATUSES, ATTACK_TYPES, OPEN_STATUSES } from './constants.js';
import { isIPv4, ValidationError } from './validate.js';

const isIsoDate = (s) => typeof s === 'string' && !Number.isNaN(Date.parse(s));
const str = (s, max = 200) => typeof s === 'string' && s.length > 0 && s.length <= max;
const MAX_BATCH = 500;
const AR_STATUSES = ['EXECUTED', 'FAILED', 'PENDING'];

function check(errors, cond, field, message) {
  if (!cond) errors.push({ field, message });
}

function batch(body, key) {
  const list = Array.isArray(body) ? body : body?.[key];
  if (!Array.isArray(list) || list.length === 0) throw new ValidationError([{ field: key, message: `non-empty array of up to ${MAX_BATCH}` }]);
  if (list.length > MAX_BATCH) throw new ValidationError([{ field: key, message: `at most ${MAX_BATCH} per request` }]);
  return list;
}

export function createWazuhIngest({ store, audit, now = () => new Date() }) {
  const iso = () => now().toISOString();

  // Agents: one per test host. Upserted by Wazuh's agent id ("001", "002", ...).
  async function upsertAgents(body) {
    const list = batch(body, 'agents');
    const e = [];
    list.forEach((a, i) => {
      const p = `agents[${i}]`;
      if (!a || typeof a !== 'object') return e.push({ field: p, message: 'must be an object' });
      check(e, str(a.agent_id, 20), `${p}.agent_id`, 'required string, up to 20 chars');
      check(e, str(a.name, 120), `${p}.name`, 'required string');
      if (a.ip != null) check(e, isIPv4(a.ip), `${p}.ip`, 'IPv4 address');
      check(e, WAZUH_AGENT_STATUSES.includes(a.status), `${p}.status`, `one of ${WAZUH_AGENT_STATUSES.join(', ')}`);
      if (a.last_keepalive != null) check(e, isIsoDate(a.last_keepalive), `${p}.last_keepalive`, 'ISO-8601 timestamp');
      for (const k of ['os', 'version', 'group']) if (a[k] != null) check(e, str(a[k], 120), `${p}.${k}`, 'string, up to 120 chars');
    });
    if (e.length) throw new ValidationError(e);

    let created = 0; let updated = 0;
    for (const a of list) {
      // Only the fields that were sent: a keep-alive with just id, name and status must not
      // wipe the agent's address or OS.
      const row = { agent_id: a.agent_id, name: a.name, status: a.status };
      for (const k of ['ip', 'os', 'version', 'group', 'last_keepalive']) if (a[k] !== undefined) row[k] = a[k];
      const existing = (await store.list('wazuh_agents', { agent_id: a.agent_id }))[0];
      if (existing) { await store.update('wazuh_agents', existing.id, row); updated++; }
      else {
        await store.insert('wazuh_agents', { ip: null, os: null, version: null, group: null, last_keepalive: null, ...row, registered_at: iso() });
        created++;
      }
    }
    return { created, updated };
  }

  // Host alerts that are not part of an incident (logins, file integrity, rootcheck, ...),
  // shown in the dashboard's Wazuh alert feed. Re-sending an alert_id is ignored.
  async function ingestAlerts(body) {
    const list = batch(body, 'alerts');
    const e = [];
    list.forEach((a, i) => {
      const p = `alerts[${i}]`;
      if (!a || typeof a !== 'object') return e.push({ field: p, message: 'must be an object' });
      check(e, str(a.alert_id, 100), `${p}.alert_id`, 'required string');
      if (a.source != null) check(e, a.source === 'wazuh', `${p}.source`, "must be 'wazuh'");
      check(e, isIsoDate(a.detected_at), `${p}.detected_at`, 'ISO-8601 timestamp required');
      check(e, str(a.rule_id, 20), `${p}.rule_id`, 'required string (the Wazuh rule id)');
      check(e, Number.isInteger(a.wazuh_level) && a.wazuh_level >= 0 && a.wazuh_level <= 15, `${p}.wazuh_level`, 'integer 0-15');
      check(e, str(a.agent_id, 20), `${p}.agent_id`, 'required string');
      if (a.attack_type != null) check(e, ATTACK_TYPES.includes(a.attack_type), `${p}.attack_type`, `one of ${ATTACK_TYPES.join(', ')}`);
      if (a.source_ip != null) check(e, isIPv4(a.source_ip), `${p}.source_ip`, 'IPv4 address');
      if (a.destination_ip != null) check(e, isIPv4(a.destination_ip), `${p}.destination_ip`, 'IPv4 address');
      if (a.groups != null) check(e, Array.isArray(a.groups) && a.groups.every((g) => str(g, 60)), `${p}.groups`, 'array of strings');
    });
    if (e.length) throw new ValidationError(e);

    const seen = new Set((await store.list('alerts', { source: 'wazuh' })).map((a) => a.alert_id));
    let stored = 0; let duplicates = 0;
    for (const a of list) {
      if (seen.has(a.alert_id)) { duplicates++; continue; }
      seen.add(a.alert_id);
      const agent = (await store.list('wazuh_agents', { agent_id: a.agent_id }))[0];
      await store.insert('alerts', {
        incident_id: null, alert_id: a.alert_id, source: 'wazuh', detected_at: a.detected_at,
        attack_type: a.attack_type ?? null, rule_id: a.rule_id, rule_name: a.rule_name ? String(a.rule_name).slice(0, 300) : null,
        wazuh_level: a.wazuh_level, agent_id: a.agent_id, agent_name: a.agent_name ?? agent?.name ?? null, groups: a.groups ?? [],
        source_ip: a.source_ip ?? null, destination_ip: a.destination_ip ?? agent?.ip ?? null, destination_port: a.destination_port ?? null,
        protocol: a.protocol ?? null, confidence: null, metrics: {}, full_log: a.full_log ? String(a.full_log).slice(0, 2000) : null,
      });
      stored++;
    }
    return { stored, duplicates };
  }

  // The outcome of a Wazuh Active Response. When the backend blocks a source automatically
  // it records the response on the attacked host's agent; Member 2's responder then reports
  // what actually happened, which replaces that record's status. A report with no matching
  // record (e.g. a block Wazuh started itself) is stored as a new one.
  async function reportActiveResponse(body) {
    const e = [];
    const x = body || {};
    check(e, str(x.agent_id, 20), 'agent_id', 'required string');
    check(e, isIPv4(x.srcip), 'srcip', 'IPv4 address required (the blocked source)');
    check(e, AR_STATUSES.includes(x.status), 'status', AR_STATUSES.join(' | '));
    if (x.command != null) check(e, str(x.command, 60), 'command', 'string, up to 60 chars');
    if (x.message != null) check(e, typeof x.message === 'string' && x.message.length <= 500, 'message', 'string up to 500 chars');
    if (x.timeout_sec != null) check(e, Number.isInteger(x.timeout_sec) && x.timeout_sec >= 0, 'timeout_sec', 'non-negative integer');
    if (x.at != null) check(e, isIsoDate(x.at), 'at', 'ISO-8601 timestamp');
    if (e.length) throw new ValidationError(e);

    const command = x.command || 'firewall-drop';
    const at = x.at || iso();
    const since = new Date(Date.parse(at) - 60 * 60000).toISOString();
    const match = (await store.list('wazuh_active_responses', { agent_id: x.agent_id, srcip: x.srcip }))
      .filter((r) => r.command === command && r.at >= since)
      .sort((a, b) => (a.at < b.at ? 1 : -1))[0];

    let row;
    if (match) {
      row = await store.update('wazuh_active_responses', match.id, { status: x.status, message: x.message ?? match.message, ...(x.timeout_sec != null ? { timeout_sec: x.timeout_sec } : {}) });
    } else {
      const agent = (await store.list('wazuh_agents', { agent_id: x.agent_id }))[0];
      const incident = (await store.list('incidents', { source_ip: x.srcip }))
        .filter((i) => OPEN_STATUSES.includes(i.status)).sort((a, b) => (a.detected_at < b.detected_at ? 1 : -1))[0];
      row = await store.insert('wazuh_active_responses', {
        at, command, agent_id: x.agent_id, agent_name: agent?.name ?? null, srcip: x.srcip, timeout_sec: x.timeout_sec ?? null,
        status: x.status, message: x.message ?? null, incident_id: incident?.id ?? null, response_id: null,
      });
    }
    await audit({ id: null, name: 'wazuh', role: 'SYSTEM' }, 'WAZUH_ACTIVE_RESPONSE', x.srcip, x.status === 'FAILED' ? 'FAILURE' : 'SUCCESS',
      { agent_id: x.agent_id, command, status: x.status, message: x.message ?? null });
    return { active_response: row, matched: Boolean(match) };
  }

  return { upsertAgents, ingestAlerts, reportActiveResponse };
}
