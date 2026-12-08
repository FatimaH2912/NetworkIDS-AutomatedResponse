// Business logic for incident management, response, statistics, users and audit.
// Pure JavaScript: runs in Node (Express backend) and in the browser (dashboard demo mode).
//
// Every function that acts on behalf of a person takes `actor` = { id, name, role }.
// Permission checks happen in the HTTP layer (requirePermission) AND here for the
// sensitive operations, so the browser demo enforces the same rules as the API.

import {
  TRANSITIONS, OPEN_STATUSES, severityFor, ATTACK_TYPES, SEVERITIES, STATUSES, ROLES,
  ALERT_SOURCES, DETECTION_MODES, detectionModeOf,
} from './constants.js';
import { can } from './rbac.js';
import { inAnyCidr } from './net.js';
import {
  isIPv4, validateScoredIncident, validateStatusChange, validateBlock, validateNewUser, ValidationError,
} from './validate.js';

export class HttpError extends Error {
  constructor(status, message, details) {
    super(message);
    this.status = status;
    this.details = details;
  }
}

export const SYSTEM_ACTOR = { id: null, name: 'system', role: 'SYSTEM' };

const DAY = 86400000;
const HOUR = 3600000;

export function createServices({ store, config = {}, auth = null, now = () => new Date() }) {
  const cfg = {
    allowedResponseCidrs: ['192.168.56.0/24'],
    autoBlockThreshold: 81,            // risk score at/above which BLOCK_IP is automatic
    autoMarkThreshold: 61,             // risk score at/above which MARK_SUSPICIOUS is automatic
    autoBlockEnabled: true,
    defaultBlockMinutes: 60,
    ...config,
  };

  const iso = () => now().toISOString();

  function assertCan(actor, perm) {
    if (!actor || !can(actor.role, perm)) throw new HttpError(403, 'You do not have permission to perform this action.');
  }

  // ------------------------------------------------------------------ audit
  // Sign-in lockout, counted from the audit log so it holds across server instances
  // (serverless functions don't share memory). Too many failures for one account, or
  // from one IP address, in the window locks further attempts until the window passes.
  const LOCKOUT = { windowMinutes: 15, perAccount: 5, perIp: 20 };
  async function loginLockout(email, ip) {
    const since = ['at', new Date(now().getTime() - LOCKOUT.windowMinutes * 60000).toISOString()];
    const [forAccount, forIp] = await Promise.all([
      store.count('audit_logs', { action: 'USER_LOGIN_FAILED', target: email }, since),
      ip ? store.count('audit_logs', { action: 'USER_LOGIN_FAILED', ip }, since) : 0,
    ]);
    const locked = forAccount >= LOCKOUT.perAccount || forIp >= LOCKOUT.perIp;
    return { locked, retryAfterSeconds: locked ? LOCKOUT.windowMinutes * 60 : 0, reason: forAccount >= LOCKOUT.perAccount ? 'account' : 'ip' };
  }

  async function audit(actor, action, target, result = 'SUCCESS', details = null, ip = null) {
    return store.insert('audit_logs', {
      at: iso(),
      user_id: actor?.id ?? null,
      user_name: actor?.name ?? 'anonymous',
      role: actor?.role ?? null,
      action,
      target: target == null ? null : String(target),
      result,
      details,
      ip,
    });
  }

  // ------------------------------------------------------------- redaction
  const isFull = (actor) => can(actor.role, 'incidents:view_full');

  function redactIncident(inc, actor) {
    if (isFull(actor)) return inc;
    // Viewer: non-sensitive fields only (no IPs, ports, rule, evidence, metrics).
    const { id, code, detected_at, created_at, updated_at, attack_type, severity, risk_score, status, sources } = inc;
    return { id, code, detected_at, created_at, updated_at, attack_type, severity, risk_score, status, sources, redacted: true };
  }

  // ------------------------------------------------------------- incidents
  async function listIncidents(actor, q = {}) {
    let rows = await store.list('incidents');
    const full = isFull(actor);
    if (q.status) rows = rows.filter((r) => q.status.split(',').includes(r.status));
    if (q.severity) rows = rows.filter((r) => q.severity.split(',').includes(r.severity));
    if (q.attack_type) rows = rows.filter((r) => q.attack_type.split(',').includes(r.attack_type));
    if (q.open === 'true') rows = rows.filter((r) => OPEN_STATUSES.includes(r.status));
    // Detected by: NETWORK (sensor only), WAZUH (Wazuh only) or HYBRID (both, correlated).
    if (q.detection) rows = rows.filter((r) => q.detection.split(',').includes(detectionModeOf(r.sources)));
    if (q.from) rows = rows.filter((r) => r.detected_at >= q.from);
    if (q.to) rows = rows.filter((r) => r.detected_at <= q.to);
    if (q.search && full) {
      const s = String(q.search).toLowerCase();
      rows = rows.filter((r) => [r.code, r.source_ip, r.destination_ip, r.detection_rule].some((v) => v && String(v).toLowerCase().includes(s)));
    }
    if (q.source_ip && full) rows = rows.filter((r) => r.source_ip === q.source_ip);

    const sortable = ['detected_at', 'risk_score', 'status', 'attack_type', 'code'];
    const sort = sortable.includes(q.sort) ? q.sort : 'detected_at';
    const dir = q.order === 'asc' ? 1 : -1;
    rows.sort((a, b) => (a[sort] > b[sort] ? dir : a[sort] < b[sort] ? -dir : b.id - a.id));

    const limit = Math.min(Math.max(parseInt(q.limit, 10) || 25, 1), 200);
    const page = Math.max(parseInt(q.page, 10) || 1, 1);
    const total = rows.length;
    const items = rows.slice((page - 1) * limit, page * limit).map((r) => redactIncident(r, actor));
    return { items, total, page, limit, pages: Math.max(1, Math.ceil(total / limit)) };
  }

  async function loadIncident(id) {
    const inc = await store.get('incidents', id);
    if (!inc) throw new HttpError(404, 'Incident not found.');
    return inc;
  }

  async function getIncident(actor, id) {
    assertCan(actor, 'incidents:view');
    const inc = await loadIncident(id);
    if (!isFull(actor)) return { incident: redactIncident(inc, actor) };

    const [alerts, evidence, timeline, responses] = await Promise.all([
      store.list('alerts', { incident_id: inc.id }),
      store.list('evidence', { incident_id: inc.id }),
      store.list('incident_events', { incident_id: inc.id }),
      store.list('responses', { incident_id: inc.id }),
    ]);
    const blocks = (await store.list('blocklist', { ip: inc.source_ip })).sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
    await audit(actor, 'INCIDENT_VIEWED', inc.code);
    return {
      incident: inc,
      alerts: alerts.sort((a, b) => (a.detected_at < b.detected_at ? -1 : 1)),
      evidence: can(actor.role, 'evidence:view') ? evidence : [],
      timeline: timeline.sort((a, b) => (a.at < b.at ? -1 : 1)),
      responses: responses.sort((a, b) => (a.created_at < b.created_at ? -1 : 1)),
      source_block: blocks.find((b) => b.status === 'ACTIVE') || null,
      allowed_transitions: TRANSITIONS[inc.status],
    };
  }

  async function getEvidence(actor, id) {
    assertCan(actor, 'evidence:view');
    const inc = await loadIncident(id);
    const evidence = await store.list('evidence', { incident_id: inc.id });
    await audit(actor, 'EVIDENCE_VIEWED', inc.code, 'SUCCESS', { files: evidence.map((e) => e.reference) });
    return evidence;
  }

  async function changeStatus(actor, id, body) {
    assertCan(actor, 'incidents:update');
    const { status, note } = validateStatusChange(body);
    const inc = await loadIncident(id);
    if (inc.status === status) throw new HttpError(409, `Incident is already ${status}.`);
    if (!TRANSITIONS[inc.status].includes(status)) {
      await audit(actor, 'INCIDENT_STATUS_CHANGED', inc.code, 'FAILURE', { from: inc.status, to: status, reason: 'invalid transition' });
      throw new HttpError(409, `Cannot move an incident from ${inc.status} to ${status}.`, { allowed: TRANSITIONS[inc.status] });
    }
    const patch = { status };
    if (status === 'RESOLVED' || status === 'FALSE_POSITIVE') patch.closed_at = iso();
    if (status === 'INVESTIGATING') { patch.assigned_to = actor.name; patch.closed_at = null; }
    const updated = await store.update('incidents', inc.id, patch);
    await store.insert('incident_events', { incident_id: inc.id, at: iso(), type: 'STATUS_CHANGED', actor: actor.name, from_status: inc.status, to_status: status, note });
    await audit(actor, 'INCIDENT_STATUS_CHANGED', inc.code, 'SUCCESS', { from: inc.status, to: status, note });
    return updated;
  }

  // ------------------------------------------------------- pipeline ingest
  // Accepts a ScoredIncident from Member 3 (see docs/integration-contract.md).
  // Idempotent: an open incident with the same correlation_key is merged, not duplicated.
  async function ingestIncident(payload) {
    const x = validateScoredIncident(payload);
    x.risk_score = Math.round(x.risk_score);
    // Severity always follows the proposal's bands for the score; the database enforces the same rule.
    const severity = severityFor(x.risk_score);
    const open = (await store.list('incidents', { correlation_key: x.correlation_key })).find((r) => OPEN_STATUSES.includes(r.status));

    let incident;
    let created = false;
    const existingAlertIds = new Set();

    if (open) {
      (await store.list('alerts', { incident_id: open.id })).forEach((a) => existingAlertIds.add(a.alert_id));
      const score = Math.max(open.risk_score, x.risk_score);
      incident = await store.update('incidents', open.id, {
        risk_score: score,
        severity: severityFor(score),
        confidence: Math.max(open.confidence ?? 0, x.confidence ?? 0),
        metrics: { ...(open.metrics || {}), ...(x.metrics || {}) },
        score_breakdown: x.score_breakdown ?? open.score_breakdown,
        last_seen_at: x.detected_at,
        sources: sourcesOf([...(open.sources || ['network']), ...x.alerts.map((a) => a.source || 'network')]),
      });
      await store.insert('incident_events', { incident_id: open.id, at: iso(), type: 'ALERT_MERGED', actor: 'pipeline', note: `Merged ${x.alerts.length} alert(s); risk ${open.risk_score} → ${score}` });
    } else {
      const firstNet = x.alerts.find((a) => (a.source || 'network') === 'network');
      let network_event_id = null;
      if (firstNet) {
        const ne = await store.insert('network_events', {
          at: firstNet.detected_at,
          source_ip: firstNet.source_ip,
          destination_ip: firstNet.destination_ip ?? null,
          source_port: firstNet.source_port ?? null,
          destination_port: firstNet.destination_port ?? null,
          protocol: firstNet.protocol ?? x.protocol ?? null,
          packet_count: firstNet.metrics?.packet_count ?? null,
          traffic_volume: firstNet.metrics?.bytes ?? null,
          flow_duration: firstNet.metrics?.duration_sec ?? null,
        });
        network_event_id = ne.id;
      }
      incident = await store.insert('incidents', {
        correlation_key: x.correlation_key,
        detected_at: x.detected_at,
        last_seen_at: x.detected_at,
        source_ip: x.source_ip,
        destination_ip: x.destination_ip ?? null,
        source_port: x.source_port ?? null,
        destination_port: x.destination_port ?? null,
        protocol: x.protocol ?? null,
        attack_type: x.attack_type,
        risk_score: Math.round(x.risk_score),
        severity,
        status: 'NEW',
        detection_rule: x.detection_rule,
        confidence: x.confidence ?? null,
        metrics: x.metrics ?? {},
        score_breakdown: x.score_breakdown ?? null,
        recommended_response: x.recommended_response ?? 'NONE',
        sources: sourcesOf(x.alerts.map((a) => a.source || 'network')),
        response_taken: null,
        assigned_to: null,
        network_event_id,
      });
      created = true;
      await store.insert('incident_events', { incident_id: incident.id, at: iso(), type: 'CREATED', actor: 'pipeline', to_status: 'NEW', note: x.detection_rule });
      await audit(SYSTEM_ACTOR, 'INCIDENT_CREATED', incident.code, 'SUCCESS', { attack_type: x.attack_type, risk_score: incident.risk_score, source_ip: x.source_ip });
      if (network_event_id) await store.update('network_events', network_event_id, { incident_id: incident.id });
    }

    for (const a of x.alerts) {
      if (existingAlertIds.has(a.alert_id)) continue;
      await store.insert('alerts', {
        incident_id: incident.id,
        alert_id: a.alert_id,
        source: a.source || 'network',
        detected_at: a.detected_at,
        attack_type: a.attack_type,
        rule_id: a.rule_id ?? null,
        rule_name: a.rule_name ?? null,
        source_ip: a.source_ip,
        destination_ip: a.destination_ip ?? null,
        destination_port: a.destination_port ?? null,
        protocol: a.protocol ?? null,
        confidence: a.confidence ?? null,
        metrics: a.metrics ?? {},
        // Wazuh alerts (Member 2's ingestion service) carry the rule level, the agent and the raw log line.
        ...(a.source === 'wazuh' ? {
          wazuh_level: a.wazuh_level ?? null, agent_id: a.agent_id ?? null, agent_name: a.agent_name ?? null,
          groups: a.groups ?? [], full_log: a.full_log ? String(a.full_log).slice(0, 2000) : null,
        } : {}),
      });
    }
    const existingEvidence = new Set((await store.list('evidence', { incident_id: incident.id })).map((e) => e.reference));
    for (const ev of x.evidence || []) {
      if (!ev?.reference || existingEvidence.has(ev.reference)) continue;
      await store.insert('evidence', {
        incident_id: incident.id,
        type: ev.type ? String(ev.type).toUpperCase() : 'PCAP',
        reference: String(ev.reference).slice(0, 300),
        sha256: ev.sha256 ? ev.sha256.toLowerCase() : null,
        size_bytes: ev.size_bytes ?? null,
        captured_at: ev.captured_at ?? x.detected_at,
        status: 'AVAILABLE',
      });
    }

    const auto_response = await maybeAutoRespond(incident, x.recommended_response);
    return { incident: await store.get('incidents', incident.id), created, merged: !created, auto_response };
  }

  const sourcesOf = (list) => ALERT_SOURCES.filter((s2) => list.includes(s2));

  // Automated response policy (proposal section 17), restricted to the controlled test network (section 32).
  async function maybeAutoRespond(incident, recommended) {
    // Critical (>= autoBlockThreshold): temporary block. High (>= autoMarkThreshold): mark the
    // source suspicious. Lower scores are left for an analyst to judge.
    if (!cfg.autoBlockEnabled) return { action: 'NONE', reason: 'auto-response disabled' };
    if (recommended === 'NONE') return { action: 'NONE', reason: 'pipeline recommended no response' };
    const markAt = cfg.autoMarkThreshold ?? 61;
    if (incident.risk_score < markAt) return { action: 'NONE', reason: `risk ${incident.risk_score} below threshold ${markAt}` };
    const wantBlock = incident.risk_score >= cfg.autoBlockThreshold && recommended !== 'MARK_SUSPICIOUS';
    if (!inAnyCidr(incident.source_ip, cfg.allowedResponseCidrs)) {
      await audit(SYSTEM_ACTOR, 'IP_BLOCKED', incident.source_ip, 'DENIED', { incident: incident.code, reason: 'outside designated test networks' });
      return { action: 'NONE', reason: 'source outside designated test networks' };
    }
    const active = await activeBlockFor(incident.source_ip);
    if (active) {
      await linkResponseToIncident(incident, `Source already blocked (${active.status})`);
      return { action: 'NONE', reason: 'source already on blocklist', blocklist_id: active.id };
    }
    if (!wantBlock) {
      if ((await store.list('watchlist', { ip: incident.source_ip })).length) return { action: 'NONE', reason: 'source already marked suspicious' };
      await markSuspicious(SYSTEM_ACTOR, { ip: incident.source_ip, incident_id: incident.id }, { internal: true });
      return { action: 'MARK_SUSPICIOUS' };
    }
    const entry = await blockIp(SYSTEM_ACTOR, {
      ip: incident.source_ip, incident_id: incident.id, duration_minutes: cfg.defaultBlockMinutes,
      reason: `Automated: ${incident.attack_type} risk ${incident.risk_score}`,
    }, { internal: true, origin: 'AUTOMATED' });
    await recordActiveResponse(incident, entry);
    return { action: 'BLOCK_IP', blocklist_id: entry.id, status: entry.status };
  }

  // -------------------------------------------------------------- responses
  async function expireBlocks() {
    const t = iso();
    for (const b of await store.list('blocklist', { status: 'ACTIVE' })) {
      if (b.expires_at && b.expires_at <= t) {
        await store.update('blocklist', b.id, { status: 'EXPIRED' });
        if (b.response_id) await store.update('responses', b.response_id, { status: 'EXPIRED' });
      }
    }
  }

  async function activeBlockFor(ip) {
    await expireBlocks();
    return (await store.list('blocklist', { ip })).find((b) => b.status === 'ACTIVE') || null;
  }

  async function linkResponseToIncident(incident, text) {
    const patch = { response_taken: text };
    if (['NEW', 'INVESTIGATING'].includes(incident.status)) {
      patch.status = 'CONTAINED';
      await store.insert('incident_events', { incident_id: incident.id, at: iso(), type: 'STATUS_CHANGED', actor: 'system', from_status: incident.status, to_status: 'CONTAINED', note: text });
    }
    await store.update('incidents', incident.id, patch);
  }

  async function blockIp(actor, body, opts = {}) {
    if (!opts.internal) assertCan(actor, 'responses:perform');
    const { ip, incident_id, duration_minutes, reason } = validateBlock(body);
    const origin = opts.origin || 'MANUAL';
    if (!inAnyCidr(ip, cfg.allowedResponseCidrs)) {
      await audit(actor, 'IP_BLOCKED', ip, 'DENIED', { reason: 'outside designated test networks', allowed: cfg.allowedResponseCidrs });
      throw new HttpError(422, `Blocking is restricted to the designated test networks (${cfg.allowedResponseCidrs.join(', ')}).`);
    }
    if (await activeBlockFor(ip)) throw new HttpError(409, `${ip} is already on the blocklist.`);
    let incident = null;
    if (incident_id != null) incident = await loadIncident(incident_id);

    const response = await store.insert('responses', {
      incident_id: incident?.id ?? null,
      action: 'BLOCK_IP',
      target: ip,
      origin,
      performed_by: actor.id,
      performed_by_name: actor.name,
      status: 'APPLIED',
      details: { reason, duration_minutes },
    });
    const entry = await store.insert('blocklist', {
      ip,
      incident_id: incident?.id ?? null,
      reason,
      status: 'ACTIVE',
      origin,
      created_by: actor.name,
      expires_at: new Date(now().getTime() + duration_minutes * 60000).toISOString(),
      response_id: response.id,
      applied_at: iso(),
    });
    if (incident) {
      await store.insert('incident_events', { incident_id: incident.id, at: iso(), type: 'RESPONSE', actor: actor.name, note: `Source ${ip} added to blocklist for ${duration_minutes} min (${origin.toLowerCase()})` });
      await linkResponseToIncident(await store.get('incidents', incident.id), `Source IP blocked (${origin.toLowerCase()}, ${duration_minutes} min)`);
    }
    await audit(actor, 'IP_BLOCKED', ip, 'SUCCESS', { incident: incident?.code ?? null, origin, duration_minutes, status: entry.status });
    return entry;
  }

  async function unblockIp(actor, blocklistId) {
    assertCan(actor, 'responses:perform');
    const entry = await store.get('blocklist', blocklistId);
    if (!entry) throw new HttpError(404, 'Blocklist entry not found.');
    if (entry.status !== 'ACTIVE') throw new HttpError(409, `Entry is ${entry.status}; nothing to unblock.`);
    const response = await store.insert('responses', {
      incident_id: entry.incident_id, action: 'UNBLOCK_IP', target: entry.ip, origin: 'MANUAL',
      performed_by: actor.id, performed_by_name: actor.name, status: 'APPLIED', details: { blocklist_id: entry.id },
    });
    const updated = await store.update('blocklist', entry.id, {
      status: 'REMOVED', removed_by: actor.name, removed_at: iso(), unblock_response_id: response.id,
    });
    if (entry.incident_id) await store.insert('incident_events', { incident_id: entry.incident_id, at: iso(), type: 'RESPONSE', actor: actor.name, note: `Source ${entry.ip} removed from blocklist` });
    await audit(actor, 'IP_UNBLOCKED', entry.ip, 'SUCCESS', { blocklist_id: entry.id });
    return updated;
  }

  async function markSuspicious(actor, body, opts = {}) {
    if (!opts.internal) assertCan(actor, 'responses:perform');
    if (!isIPv4(body?.ip)) throw new ValidationError([{ field: 'ip', message: 'IPv4 address required' }]);
    const incident = body.incident_id != null ? await loadIncident(body.incident_id) : null;
    const existing = (await store.list('watchlist', { ip: body.ip }))[0];
    const entry = existing || await store.insert('watchlist', { ip: body.ip, label: 'SUSPICIOUS', incident_id: incident?.id ?? null, created_by: actor.name });
    await store.insert('responses', {
      incident_id: incident?.id ?? null, action: 'MARK_SUSPICIOUS', target: body.ip, origin: opts.internal ? 'AUTOMATED' : 'MANUAL',
      performed_by: actor.id, performed_by_name: actor.name, status: 'APPLIED', details: {},
    });
    if (incident) {
      await store.insert('incident_events', { incident_id: incident.id, at: iso(), type: 'RESPONSE', actor: actor.name, note: `Source ${body.ip} marked suspicious` });
      if (!incident.response_taken) await store.update('incidents', incident.id, { response_taken: 'Source marked suspicious' });
    }
    await audit(actor, 'IP_MARKED_SUSPICIOUS', body.ip, 'SUCCESS', { incident: incident?.code ?? null });
    return entry;
  }

  async function listBlocklist(actor, q = {}) {
    assertCan(actor, 'responses:view');
    await expireBlocks();
    let rows = await store.list('blocklist');
    if (q.status) rows = rows.filter((r) => q.status.split(',').includes(r.status));
    const incidents = new Map((await store.list('incidents')).map((i) => [i.id, i.code]));
    return rows.map((r) => ({ ...r, incident_code: incidents.get(r.incident_id) ?? null })).sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
  }

  async function listResponses(actor) {
    assertCan(actor, 'responses:view');
    const incidents = new Map((await store.list('incidents')).map((i) => [i.id, i.code]));
    return (await store.list('responses'))
      .map((r) => ({ ...r, incident_code: incidents.get(r.incident_id) ?? null }))
      .sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
  }

  async function listWatchlist(actor) {
    assertCan(actor, 'responses:view');
    return (await store.list('watchlist')).sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
  }

  // ------------------------------------------------------------ statistics
  const countBy = (rows, key, keys) => {
    const out = Object.fromEntries((keys || []).map((k) => [k, 0]));
    rows.forEach((r) => { out[r[key]] = (out[r[key]] || 0) + 1; });
    return out;
  };

  async function overview(actor) {
    assertCan(actor, 'stats:view');
    await expireBlocks();
    const [incidents, blocks, traffic] = await Promise.all([store.list('incidents'), store.list('blocklist', { status: 'ACTIVE' }), store.list('traffic_stats')]);
    const t = now().getTime();
    const since24 = new Date(t - DAY).toISOString();
    const since48 = new Date(t - 2 * DAY).toISOString();
    const last24 = incidents.filter((i) => i.detected_at >= since24);
    const prev24 = incidents.filter((i) => i.detected_at >= since48 && i.detected_at < since24);
    const traffic24 = traffic.filter((b) => b.bucket >= since24);

    // hourly trend for the last 24h
    const hours = [];
    for (let h = 23; h >= 0; h--) {
      const start = new Date(Math.floor((t - h * HOUR) / HOUR) * HOUR);
      const end = new Date(start.getTime() + HOUR);
      const s = start.toISOString(); const e = end.toISOString();
      const tb = traffic.filter((b) => b.bucket >= s && b.bucket < e);
      hours.push({
        hour: s,
        packets: tb.reduce((a, b) => a + b.packets, 0),
        bytes: tb.reduce((a, b) => a + b.bytes, 0),
        incidents: incidents.filter((i) => i.detected_at >= s && i.detected_at < e).length,
      });
    }

    const recent = [...incidents].sort((a, b) => (a.detected_at < b.detected_at ? 1 : -1)).slice(0, 8).map((i) => redactIncident(i, actor));
    return {
      totals: {
        total_incidents: incidents.length,
        incidents_24h: last24.length,
        incidents_prev_24h: prev24.length,
        active_alerts: incidents.filter((i) => i.status === 'NEW' || i.status === 'INVESTIGATING').length,
        critical_open: incidents.filter((i) => i.severity === 'CRITICAL' && OPEN_STATUSES.includes(i.status)).length,
        blocked_ips: blocks.length,
        packets_24h: traffic24.reduce((a, b) => a + b.packets, 0),
        bytes_24h: traffic24.reduce((a, b) => a + b.bytes, 0),
        flows_24h: traffic24.reduce((a, b) => a + (b.flows || 0), 0),
      },
      by_type: countBy(incidents.filter((i) => OPEN_STATUSES.includes(i.status)), 'attack_type', ATTACK_TYPES),
      by_status: countBy(incidents, 'status', STATUSES),
      traffic_trend: hours,
      recent,
    };
  }

  // ------------------------------------------------------------------ wazuh
  // Member 2 runs Wazuh on the test hosts. Its ingestion service sends host alerts through
  // the same ingest endpoint (source = "wazuh"), and Wazuh Active Response carries out blocks
  // on the targeted host. These views show the agents, their alerts and those responses.
  const agentFor = async (ip) => (ip ? (await store.list('wazuh_agents', { ip }))[0] || null : null);

  // Records the Wazuh Active Response for an automated block on the host that was attacked.
  // (In the real system Member 2's responder reports the result; here the record shows what ran.)
  async function recordActiveResponse(incident, block) {
    const agent = await agentFor(incident.destination_ip);
    if (!agent) return null;
    const up = agent.status === 'ACTIVE';
    return store.insert('wazuh_active_responses', {
      at: iso(), command: 'firewall-drop', agent_id: agent.agent_id, agent_name: agent.name, srcip: incident.source_ip,
      timeout_sec: Math.max(0, Math.round((Date.parse(block.expires_at) - now().getTime()) / 1000)),
      status: up ? 'EXECUTED' : 'FAILED', message: up ? `iptables -I INPUT -s ${incident.source_ip} -j DROP` : 'Agent not connected',
      incident_id: incident.id, response_id: block.response_id ?? null,
    });
  }

  async function wazuhOverview(actor) {
    assertCan(actor, 'wazuh:view');
    const t = now().getTime();
    const since24 = new Date(t - DAY).toISOString();
    const [agents, allAlerts, ars, incidents] = await Promise.all([
      store.list('wazuh_agents'), store.list('alerts', { source: 'wazuh' }), store.list('wazuh_active_responses'), store.list('incidents'),
    ]);
    const recent = allAlerts.filter((a) => a.detected_at >= since24);
    const codes = Object.fromEntries(incidents.map((i) => [i.id, i.code]));

    const byLevel = { low: 0, medium: 0, high: 0, critical: 0 };
    recent.forEach((a) => {
      const l = a.wazuh_level ?? 0;
      byLevel[l >= 12 ? 'critical' : l >= 10 ? 'high' : l >= 7 ? 'medium' : 'low']++;
    });

    const ruleCounts = {};
    allAlerts.filter((a) => a.detected_at >= new Date(t - 7 * DAY).toISOString()).forEach((a) => {
      const k = a.rule_id;
      ruleCounts[k] = ruleCounts[k] || { rule_id: k, rule_name: a.rule_name, level: a.wazuh_level, count: 0, incidents: new Set() };
      ruleCounts[k].count++;
      if (a.incident_id) ruleCounts[k].incidents.add(a.incident_id);
    });
    const top_rules = Object.values(ruleCounts).sort((a, b) => b.count - a.count || b.level - a.level).slice(0, 8).map((x) => ({ ...x, incidents: x.incidents.size }));

    const open = incidents.filter((i) => OPEN_STATUSES.includes(i.status));
    return {
      summary: {
        agents_total: agents.length,
        agents_active: agents.filter((a) => a.status === 'ACTIVE').length,
        alerts_24h: recent.length,
        high_24h: recent.filter((a) => (a.wazuh_level ?? 0) >= 10).length,
        open_incidents_with_wazuh: open.filter((i) => (i.sources || []).includes('wazuh')).length,
        open_incidents_correlated: open.filter((i) => detectionModeOf(i.sources) === 'HYBRID').length,
        active_responses_7d: ars.filter((x) => x.at >= new Date(t - 7 * DAY).toISOString()).length,
      },
      agents: agents.map((ag) => ({ ...ag, alerts_24h: recent.filter((a) => a.agent_id === ag.agent_id).length })).sort((a, b) => a.agent_id.localeCompare(b.agent_id)),
      by_level: byLevel,
      top_rules,
      active_responses: ars.sort((a, b) => (a.at < b.at ? 1 : -1)).slice(0, 25).map((x) => ({ ...x, incident_code: codes[x.incident_id] || null })),
    };
  }

  async function listWazuhAlerts(actor, q = {}) {
    assertCan(actor, 'wazuh:view');
    let rows = await store.list('alerts', { source: 'wazuh' });
    const min = parseInt(q.min_level, 10);
    if (Number.isFinite(min)) rows = rows.filter((a) => (a.wazuh_level ?? 0) >= min);
    if (q.agent_id) rows = rows.filter((a) => a.agent_id === q.agent_id);
    if (q.linked === 'true') rows = rows.filter((a) => a.incident_id);
    if (q.linked === 'false') rows = rows.filter((a) => !a.incident_id);
    if (q.search) {
      const s2 = String(q.search).toLowerCase();
      rows = rows.filter((a) => [a.rule_id, a.rule_name, a.source_ip, a.agent_name, a.full_log].some((v) => v && String(v).toLowerCase().includes(s2)));
    }
    rows.sort((a, b) => (a.detected_at < b.detected_at ? 1 : a.detected_at > b.detected_at ? -1 : b.id - a.id));
    const limit = Math.min(Math.max(parseInt(q.limit, 10) || 25, 1), 200);
    const page = Math.max(parseInt(q.page, 10) || 1, 1);
    const codes = Object.fromEntries((await store.list('incidents')).map((i) => [i.id, i.code]));
    const items = rows.slice((page - 1) * limit, page * limit).map((a) => ({ ...a, incident_code: a.incident_id ? codes[a.incident_id] || null : null }));
    return { items, total: rows.length, page, limit, pages: Math.max(1, Math.ceil(rows.length / limit)) };
  }

  async function analytics(actor, q = {}) {
    assertCan(actor, 'stats:view');
    const days = Math.min(Math.max(parseInt(q.days, 10) || 14, 1), 90);
    const t = now().getTime();
    const since = new Date(t - days * DAY).toISOString();
    const rows = (await store.list('incidents')).filter((i) => i.detected_at >= since);
    const full = isFull(actor);

    const overTime = [];
    for (let d = days - 1; d >= 0; d--) {
      const day = new Date(t - d * DAY).toISOString().slice(0, 10);
      const dayRows = rows.filter((i) => i.detected_at.slice(0, 10) === day);
      overTime.push({ date: day, total: dayRows.length, ...countBy(dayRows, 'attack_type', ATTACK_TYPES) });
    }

    // Source IPs are sensitive: viewers get no per-source breakdown.
    const srcCounts = {};
    (full ? rows : []).forEach((i) => {
      const k = i.source_ip;
      srcCounts[k] = srcCounts[k] || { ip: k, incidents: 0, max_risk: 0, types: new Set() };
      srcCounts[k].incidents++;
      srcCounts[k].max_risk = Math.max(srcCounts[k].max_risk, i.risk_score);
      srcCounts[k].types.add(i.attack_type);
    });
    const top_sources = Object.values(srcCounts).sort((a, b) => b.incidents - a.incidents || b.max_risk - a.max_risk).slice(0, 8).map((s) => ({ ...s, types: [...s.types] }));

    const portCounts = {};
    rows.forEach((i) => {
      const ports = i.metrics?.ports_targeted?.length ? i.metrics.ports_targeted : i.destination_port != null ? [i.destination_port] : [];
      ports.forEach((p) => { portCounts[p] = (portCounts[p] || 0) + 1; });
    });
    const top_ports = Object.entries(portCounts).map(([port, count]) => ({ port: Number(port), count })).sort((a, b) => b.count - a.count).slice(0, 10);

    const contained = rows.filter((i) => i.contained_at || i.status === 'CONTAINED' || i.status === 'RESOLVED');
    return {
      days,
      total: rows.length,
      by_type: countBy(rows, 'attack_type', ATTACK_TYPES),
      by_severity: countBy(rows, 'severity', SEVERITIES),
      by_status: countBy(rows, 'status', STATUSES),
      // Member 3's comparison: what the network sensor alone, Wazuh alone, or both caught.
      by_detection: countBy(rows.map((i) => ({ mode: detectionModeOf(i.sources) })), 'mode', DETECTION_MODES),
      over_time: overTime,
      top_sources,
      top_ports,
      avg_risk: rows.length ? Math.round(rows.reduce((a, i) => a + i.risk_score, 0) / rows.length) : 0,
      false_positive_rate: rows.length ? +(rows.filter((i) => i.status === 'FALSE_POSITIVE').length / rows.length).toFixed(3) : 0,
      containment_rate: rows.length ? +(contained.length / rows.length).toFixed(3) : 0,
      masked: !full,
    };
  }

  async function report(actor, q = {}) {
    assertCan(actor, 'reports:generate');
    const to = q.to || iso();
    const from = q.from || new Date(now().getTime() - 7 * DAY).toISOString();
    const incidents = (await store.list('incidents')).filter((i) => i.detected_at >= from && i.detected_at <= to).sort((a, b) => (a.detected_at < b.detected_at ? 1 : -1));
    const ids = new Set(incidents.map((i) => i.id));
    const responses = (await store.list('responses')).filter((r) => r.created_at >= from && r.created_at <= to);
    const summary = {
      total: incidents.length,
      by_type: countBy(incidents, 'attack_type', ATTACK_TYPES),
      by_severity: countBy(incidents, 'severity', SEVERITIES),
      by_status: countBy(incidents, 'status', STATUSES),
      responses: countBy(responses, 'action'),
      unique_sources: new Set(incidents.map((i) => i.source_ip)).size,
      avg_risk: incidents.length ? Math.round(incidents.reduce((a, i) => a + i.risk_score, 0) / incidents.length) : 0,
    };
    await audit(actor, 'REPORT_GENERATED', `${from.slice(0, 10)}..${to.slice(0, 10)}`, 'SUCCESS', { incidents: incidents.length });
    return { generated_at: iso(), generated_by: actor.name, from, to, summary, incidents, responses: responses.filter((r) => r.incident_id == null || ids.has(r.incident_id)) };
  }

  async function ingestTraffic(buckets) {
    if (!Array.isArray(buckets)) throw new ValidationError([{ field: 'buckets', message: 'array required' }]);
    const existing = await store.list('traffic_stats');
    for (const b of buckets) {
      if (!b?.bucket || Number.isNaN(Date.parse(b.bucket))) throw new ValidationError([{ field: 'bucket', message: 'ISO timestamp required' }]);
      const bucket = new Date(Math.floor(Date.parse(b.bucket) / HOUR) * HOUR).toISOString();
      const row = { bucket, packets: Number(b.packets) || 0, bytes: Number(b.bytes) || 0, flows: Number(b.flows) || 0 };
      const match = existing.find((e) => e.bucket === bucket);
      if (match) await store.update('traffic_stats', match.id, { packets: match.packets + row.packets, bytes: match.bytes + row.bytes, flows: (match.flows || 0) + row.flows });
      else existing.push(await store.insert('traffic_stats', row));
    }
    return { accepted: buckets.length };
  }

  // ----------------------------------------------------------------- rules
  async function listRules(actor) {
    assertCan(actor, 'rules:view');
    return (await store.list('detection_rules')).sort((a, b) => a.id - b.id);
  }

  async function rulesForPipeline() {
    return (await store.list('detection_rules')).filter((r) => r.enabled).map(({ key, attack_type, threshold, window_seconds, params }) => ({ key, attack_type, threshold, window_seconds, params }));
  }

  async function updateRule(actor, id, body) {
    assertCan(actor, 'rules:configure');
    const rule = await store.get('detection_rules', id);
    if (!rule) throw new HttpError(404, 'Rule not found.');
    const patch = {};
    const errors = [];
    if (body.enabled != null) { if (typeof body.enabled !== 'boolean') errors.push({ field: 'enabled', message: 'boolean' }); else patch.enabled = body.enabled; }
    if (body.threshold != null) { if (!Number.isInteger(body.threshold) || body.threshold < 1 || body.threshold > 1e6) errors.push({ field: 'threshold', message: 'integer 1-1000000' }); else patch.threshold = body.threshold; }
    if (body.window_seconds != null) { if (!Number.isInteger(body.window_seconds) || body.window_seconds < 1 || body.window_seconds > 86400) errors.push({ field: 'window_seconds', message: 'integer 1-86400' }); else patch.window_seconds = body.window_seconds; }
    if (errors.length) throw new ValidationError(errors);
    if (!Object.keys(patch).length) throw new HttpError(400, 'Nothing to update.');
    const before = Object.fromEntries(Object.keys(patch).map((k) => [k, rule[k]]));
    const updated = await store.update('detection_rules', id, { ...patch, updated_by: actor.name, updated_at: iso() });
    await audit(actor, 'RULE_MODIFIED', rule.key, 'SUCCESS', { before, after: patch });
    return updated;
  }

  // ----------------------------------------------------------------- users
  const publicUser = ({ password_hash, password, token_version, ...u }) => u;

  async function listUsers(actor) {
    assertCan(actor, 'users:manage');
    return (await store.list('users')).map(publicUser).sort((a, b) => (a.created_at < b.created_at ? -1 : 1));
  }

  async function createUser(actor, body) {
    assertCan(actor, 'users:manage');
    const input = validateNewUser(body);
    if ((await store.list('users', { email: input.email })).length) throw new HttpError(409, 'A user with that email already exists.');
    if (!auth?.createUser) throw new HttpError(501, 'User creation is not available in this mode.');
    // Auth providers return the new user, plus an invite link (or invite_sent) when no password was given.
    const created = await auth.createUser(input);
    const user = created?.user ?? created;
    const invited = !input.password;
    await audit(actor, 'USER_CREATED', input.email, 'SUCCESS', { role: input.role, invited });
    return { ...publicUser(user), ...inviteFields(created) };
  }

  const inviteFields = (r) => ({
    ...(r?.invite_link ? { invite_link: r.invite_link } : {}),
    ...(r?.invite_sent ? { invite_sent: true } : {}),
  });

  // A fresh link for someone who hasn't set a password yet (or lost the first link).
  async function resendInvite(actor, id) {
    assertCan(actor, 'users:manage');
    const user = await store.get('users', id);
    if (!user) throw new HttpError(404, 'User not found.');
    if (String(user.id) === String(actor.id)) throw new HttpError(409, 'Use "Forgot password" on the sign-in page for your own account.');
    if (!auth?.inviteLink) throw new HttpError(501, 'Invites are not available in this mode.');
    const r = await auth.inviteLink(publicUser(user));
    await audit(actor, 'USER_INVITE_SENT', user.email, 'SUCCESS', { emailed: Boolean(r?.invite_sent) });
    return { user: publicUser(user), ...inviteFields(r) };
  }

  async function changeRole(actor, id, body) {
    assertCan(actor, 'users:manage');
    if (!ROLES.includes(body?.role)) throw new ValidationError([{ field: 'role', message: `one of ${ROLES.join(', ')}` }]);
    const user = await store.get('users', id);
    if (!user) throw new HttpError(404, 'User not found.');
    if (String(user.id) === String(actor.id)) throw new HttpError(409, 'You cannot change your own role.');
    if (user.role === 'ADMIN' && body.role !== 'ADMIN') {
      const admins = (await store.list('users', { role: 'ADMIN' })).length;
      if (admins <= 1) throw new HttpError(409, 'Cannot demote the last administrator.');
    }
    const updated = await store.update('users', id, { role: body.role });
    await audit(actor, 'USER_ROLE_CHANGED', user.email, 'SUCCESS', { from: user.role, to: body.role });
    return publicUser(updated);
  }

  async function listAudit(actor, q = {}) {
    assertCan(actor, 'audit:view');
    let rows = await store.list('audit_logs');
    if (q.action) rows = rows.filter((r) => q.action.split(',').includes(r.action));
    if (q.result) rows = rows.filter((r) => r.result === q.result);
    if (q.user) rows = rows.filter((r) => r.user_name?.toLowerCase().includes(String(q.user).toLowerCase()));
    rows.sort((a, b) => (a.at < b.at ? 1 : a.at > b.at ? -1 : b.id - a.id));
    const limit = Math.min(Math.max(parseInt(q.limit, 10) || 50, 1), 500);
    const page = Math.max(parseInt(q.page, 10) || 1, 1);
    return { items: rows.slice((page - 1) * limit, page * limit), total: rows.length, page, limit, pages: Math.max(1, Math.ceil(rows.length / limit)) };
  }

  return {
    config: cfg, audit,
    listIncidents, getIncident, getEvidence, changeStatus,
    loginLockout,
    ingestIncident, ingestTraffic,
    blockIp, unblockIp, markSuspicious, listBlocklist, listResponses, listWatchlist,
    overview, analytics, report,
    wazuhOverview, listWazuhAlerts,
    listRules, rulesForPipeline, updateRule,
    listUsers, createUser, resendInvite, changeRole, listAudit,
  };
}
