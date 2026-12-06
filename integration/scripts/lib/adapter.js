'use strict';
/**
 * FILE: scripts/lib/adapter.js
 * WHAT IT DOES: the translation layer between the members' formats. Pure functions, no network, no files.
 *
 *   Member 1 / 2 alerts  --(Member 3 converters + classifier)-->  Member 3 incident
 *   Member 3 incident    --(toBackendIncident)-->                 POST /api/ingest/incidents      (Member 4)
 *   Member 2 agent info  --(buildAgents)-->                       POST /api/ingest/wazuh/agents
 *   Member 2 block event --(toActiveResponse)-->                  POST /api/ingest/wazuh/active-responses
 *   Member 1 CSV rows    --(buildTrafficBuckets)-->               POST /api/ingest/traffic
 *
 * Differences it resolves (all found by reading the members' code):
 *   - Member 3 calls the flood type HIGH_VOLUME; the backend calls it DOS.
 *   - Member 3 incidents have no schema_version / correlation_key / detection_rule / recommended_response / evidence[].
 *   - Member 3 alerts use src_ip/dst_ips/dst_ports; the backend wants source_ip/destination_ip/destination_port.
 *   - Member 1 restarts alert_id at NET-0001 on every run, which would collide in the backend (alert_id is unique).
 *   - Member 2 reports a block as status "completed"; the backend wants EXECUTED | FAILED | PENDING.
 */
const crypto = require('crypto');

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const isIPv4 = (s) => typeof s === 'string' && IPV4.test(s);

// Member 3 attack type -> backend attack type
const TYPE_MAP = { PORT_SCAN: 'PORT_SCAN', BRUTE_FORCE: 'BRUTE_FORCE', HIGH_VOLUME: 'DOS', SUSPICIOUS: 'SUSPICIOUS' };
// Member 1/2 raw_type -> backend attack type (used for the per-alert label)
const RAW_TYPE_MAP = { port_scan: 'PORT_SCAN', brute_force: 'BRUTE_FORCE', high_volume: 'DOS', suspicious_activity: 'SUSPICIOUS' };

const clean = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== null && v !== ''));
const hash = (s, n = 8) => crypto.createHash('sha1').update(s).digest('hex').slice(0, n);
const toIso = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');

/**
 * Member 1 numbers its alerts NET-0001, NET-0002 ... from scratch on every run, so two runs would reuse the same ids.
 * We append a short hash of the alert's content: the same alert always gets the same id (safe to re-send),
 * different alerts never clash. Wazuh alert ids (WAZ-...) come from Wazuh itself and are left alone.
 */
function stabilizeAlertIds(rawAlerts) {
  return rawAlerts.map((a) => {
    if (!a || a.source !== 'network' || !a.alert_id || /-[0-9a-f]{8}$/.test(a.alert_id)) return a;
    return { ...a, alert_id: a.alert_id + '-' + hash([a.source_ip, a.target, a.rule_id, a.timestamp].join('|')) };
  });
}

/** One Member 3 alert (shared analytics format) -> one alert inside the backend's incident payload. */
function toBackendAlert(a, fallbackType) {
  const ev = a.evidence || {};
  const port = (a.dst_ports || []).find((p) => Number.isInteger(p));
  const level = Number.isInteger(ev.wazuh_rule_level) ? Math.min(15, Math.max(0, ev.wazuh_rule_level)) : undefined;
  const isWazuh = a.source === 'wazuh';
  return clean({
    alert_id: a.alert_id,
    source: a.source,
    detected_at: a.timestamp,
    attack_type: RAW_TYPE_MAP[String(a.raw_type || '').toLowerCase()] || fallbackType,
    source_ip: a.src_ip,
    destination_ip: (a.dst_ips || []).find(isIPv4),
    destination_port: port,
    protocol: String(a.protocol || 'tcp').toUpperCase(),
    confidence: a.detection_confidence,
    rule_id: a.rule_id || undefined,
    rule_name: ev.wazuh_rule_description || a.description || undefined,
    wazuh_level: isWazuh ? level : undefined,
    agent_id: isWazuh && ev.agent_id ? String(ev.agent_id) : undefined,
    agent_name: isWazuh ? ev.agent_name : undefined,
    full_log: isWazuh ? ev.full_log : undefined,
    metrics: clean({
      event_count: a.event_count, failed_auths: a.failed_auths, packet_count: a.packets, bytes: a.bytes,
      distinct_ports: a.distinct_ports, window_seconds: a.window_seconds,
    }),
  });
}

/** Score -> what the backend should do. Same cut-offs as the backend's own policy (81 block, 61 mark). */
function recommendedResponse(score, { blockThreshold = 81, markThreshold = 61 } = {}) {
  if (score >= blockThreshold) return 'BLOCK_IP';
  if (score >= markThreshold) return 'MARK_SUSPICIOUS';
  return 'NONE';
}

/**
 * Member 3 incident (+ the raw shared alerts it was built from) -> body for POST /api/ingest/incidents.
 * correlation_key is stable for one attack session, so re-sending after more alerts arrive MERGES into the
 * same backend incident instead of creating a duplicate.
 */
function toBackendIncident(inc, alerts, opts = {}) {
  const type = TYPE_MAP[inc.attack_type];
  if (!type) throw new Error('unknown Member 3 attack type: ' + inc.attack_type);
  const s = inc.summary || {};
  const firstMs = Date.parse(inc.first_seen);
  const netAlert = alerts.find((a) => a.source === 'network');
  const pcaps = [...new Set(alerts.map((a) => a.evidence && a.evidence.pcap_file).filter(Boolean))];
  const wazuhIds = alerts.filter((a) => a.source === 'wazuh').map((a) => a.alert_id);

  const evidence = [
    ...pcaps.map((reference) => ({ type: 'PCAP', reference: String(reference).slice(0, 300) })),
    ...wazuhIds.slice(0, 20).map((id) => ({ type: 'LOG', reference: ('wazuh-alert:' + id).slice(0, 300) })),
  ];

  const ports = s.ports || [];
  return clean({
    schema_version: '1.0',
    correlation_key: `${inc.src_ip}|${type}|${Math.floor(firstMs / 1000)}`,
    detected_at: toIso(firstMs),
    attack_type: type,
    risk_score: inc.risk_score,
    detection_rule: (netAlert || alerts[0] || {}).rule_id || 'UNKNOWN',
    source_ip: inc.src_ip,
    destination_ip: (s.targets || []).find(isIPv4),
    destination_port: ports.length > 0 && ports.length <= 2 ? ports[0] : undefined,
    protocol: 'TCP',
    confidence: s.confidence,
    recommended_response: recommendedResponse(inc.risk_score, opts),
    metrics: clean({
      attempts: s.attempts, packets: s.packets, bytes: s.bytes, distinct_ports: s.portCount,
      packets_per_sec: s.packetsPerSec === undefined ? undefined : Math.round(s.packetsPerSec * 10) / 10,
      events_per_min: s.eventsPerMin === undefined ? undefined : Math.round(s.eventsPerMin * 10) / 10,
      duration_sec: s.durationSec === undefined ? undefined : Math.round(s.durationSec),
      ports_targeted: ports.slice(0, 20),
    }),
    score_breakdown: { factors: inc.factors, bonus: inc.bonus, risk_band: inc.risk_band, also_matched: inc.also_matched, correlated: inc.correlated, analytics_incident_id: inc.incident_id },
    alerts: alerts.map((a) => toBackendAlert(a, type)),
    evidence: evidence.length ? evidence : undefined,
  });
}

/** Wazuh agents seen in Member 2's alerts / responses -> body for POST /api/ingest/wazuh/agents. */
function buildAgents(wazuhAlerts, responses = []) {
  const agents = new Map();
  const touch = (id, name, ip, ts) => {
    if (!id) return;
    const cur = agents.get(String(id)) || { agent_id: String(id), name: name || 'agent-' + id, status: 'ACTIVE' };
    if (name) cur.name = name;
    if (isIPv4(ip)) cur.ip = ip;
    if (ts && (!cur.last_keepalive || ts > cur.last_keepalive)) cur.last_keepalive = ts;
    agents.set(cur.agent_id, cur);
  };
  for (const a of wazuhAlerts) touch((a.evidence || {}).agent_id, (a.evidence || {}).agent_name, a.target, a.timestamp);
  for (const r of responses) touch(r.agent_id, r.agent_name, null, r.timestamp);
  return [...agents.values()];
}

/** Member 2 response event -> body for POST /api/ingest/wazuh/active-responses (blocks only; see README). */
function toActiveResponse(r, { timeoutSec = 600 } = {}) {
  if (!r || r.action !== 'block' || !isIPv4(r.source_ip) || !r.agent_id) return null;
  const status = r.status === 'completed' ? 'EXECUTED' : r.status === 'failed' ? 'FAILED' : 'PENDING';
  return clean({
    agent_id: String(r.agent_id), srcip: r.source_ip, status, command: 'firewall-drop', timeout_sec: timeoutSec,
    message: `Wazuh Active Response ${r.response_id || ''} ${r.status || ''} on ${r.agent_name || 'agent ' + r.agent_id}`.trim(),
    at: r.timestamp,
  });
}

/** Member 1 CSV rows ({time,len,src,dst,srcPort,dstPort,proto}) -> hourly buckets for POST /api/ingest/traffic. */
function buildTrafficBuckets(rows) {
  const HOUR = 3600 * 1000;
  const b = new Map();
  for (const r of rows) {
    const key = Math.floor((r.time * 1000) / HOUR) * HOUR;
    const cur = b.get(key) || { packets: 0, bytes: 0, flows: new Set() };
    cur.packets += 1;
    cur.bytes += r.len || 0;
    cur.flows.add([r.src, r.dst, r.srcPort, r.dstPort, r.proto].join('|'));
    b.set(key, cur);
  }
  return [...b.entries()].sort((x, y) => x[0] - y[0]).map(([k, v]) => ({ bucket: new Date(k).toISOString(), packets: v.packets, bytes: v.bytes, flows: v.flows.size }));
}

module.exports = { TYPE_MAP, RAW_TYPE_MAP, isIPv4, stabilizeAlertIds, toBackendAlert, toBackendIncident, recommendedResponse, buildAgents, toActiveResponse, buildTrafficBuckets };
