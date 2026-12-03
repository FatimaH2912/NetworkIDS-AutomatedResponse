// Incidents from Member 3's analytics (member3-analytics-evaluation), accepted as Member 3
// produces them and translated into the backend's scored-incident format:
//
//   POST /api/ingest/analytics-incidents      header X-Ingest-Key
//
// The body can be any of:
//   - what Member 3's ingestAlerts() returns:  { accepted, rejected, incidents: [{ incident, isNew, response }] }
//   - a list of incidents, or { incidents: [...] }
//   - one incident
// An incident may carry `evidence` (its raw alerts, as GET /incidents/:id returns them). With
// evidence, each alert keeps its rule, Wazuh level, agent, log line and PCAP file. Without it,
// the alerts are rebuilt from `alert_ids`.
//
// Re-sending an incident updates it: Member 3's incident_id is the correlation key, so new alerts
// merge into the open incident and the higher score is kept.
//
// Backend only: the shared files (services.js and friends) stay identical to the dashboard's copy.
import { isIPv4, ValidationError } from './validate.js';

// Member 3's attack names -> the backend's.
const ATTACK_TYPE = { PORT_SCAN: 'PORT_SCAN', BRUTE_FORCE: 'BRUTE_FORCE', HIGH_VOLUME: 'DOS', DOS: 'DOS', SUSPICIOUS: 'SUSPICIOUS' };
const MAX_BATCH = 200;

const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const positive = (v) => (num(v) != null && v > 0 ? v : null);
const port = (v) => { const n = Number(v); return Number.isInteger(n) && n >= 0 && n <= 65535 ? n : null; };
const iso = (v) => (v && !Number.isNaN(Date.parse(v)) ? new Date(v).toISOString() : null);

// Pulls the incidents out of whichever body shape was sent.
export function incidentsFromBody(body) {
  let list;
  if (Array.isArray(body)) list = body;
  else if (body && Array.isArray(body.incidents)) list = body.incidents;
  else if (body && typeof body === 'object' && body.incident_id) list = [body];
  else list = [];
  return list.map((x) => (x && typeof x === 'object' && x.incident && typeof x.incident === 'object' ? x.incident : x));
}

// Keeps only the metrics the dashboard knows how to label, dropping zeros and blanks.
function metricsFrom(o = {}, ev = {}) {
  const m = {
    distinct_ports: positive(o.distinct_ports) ?? positive(ev.distinct_ports),
    packet_count: positive(o.packets) ?? positive(ev.packet_count),
    packets_per_sec: positive(o.packetsPerSec) ?? positive(ev.packets_per_second),
    bytes: positive(o.bytes),
    attempts: positive(o.attempts) ?? positive(o.event_count),
    failed_logins: positive(o.failedAuths) ?? positive(o.failed_auths),
    connections: positive(ev.connection_count),
    duration_sec: positive(o.durationSec) ?? positive(ev.duration_seconds) ?? positive(ev.window_seconds),
  };
  return Object.fromEntries(Object.entries(m).filter(([, v]) => v != null));
}

function alertFrom(a, attackType) {
  const ev = a.evidence && typeof a.evidence === 'object' ? a.evidence : {};
  const dst = Array.isArray(a.dst_ips) ? a.dst_ips.find(isIPv4) : null;
  const ports = Array.isArray(a.dst_ports) ? a.dst_ports.map(port).filter((p) => p != null) : [];
  const dport = ports.length === 1 ? ports[0] : port(ev.dstport);
  const wazuh = a.source === 'wazuh';
  return {
    alert_id: String(a.alert_id),
    source: wazuh ? 'wazuh' : 'network',
    detected_at: iso(a.timestamp) || iso(a.detected_at),
    attack_type: attackType,
    rule_id: a.rule_id || undefined,
    rule_name: ev.wazuh_rule_description || a.description || undefined,
    source_ip: a.src_ip || a.source_ip,
    destination_ip: dst || undefined,
    destination_port: dport ?? undefined,
    protocol: a.protocol ? String(a.protocol).toUpperCase() : undefined,
    confidence: num(a.detection_confidence) != null && a.detection_confidence >= 0 && a.detection_confidence <= 1 ? a.detection_confidence : undefined,
    metrics: metricsFrom(a, ev),
    ...(wazuh ? {
      wazuh_level: Number.isInteger(Number(ev.wazuh_rule_level)) ? Number(ev.wazuh_rule_level) : undefined,
      agent_id: ev.agent_id ? String(ev.agent_id) : undefined,
      agent_name: ev.agent_name || undefined,
      full_log: ev.full_log || undefined,
    } : {}),
  };
}

// Without evidence, Members 1 and 2's id prefixes (NET-, WAZ-) say where each alert came from.
function sourceFromId(id, sources) {
  if (/^NET-/i.test(id)) return 'network';
  if (/^WAZ-/i.test(id)) return 'wazuh';
  return sources.length === 1 ? sources[0] : 'network';
}

// One Member 3 incident -> the backend's scored incident. Returns { payload } or { skip }.
export function toScoredIncident(m3) {
  if (!m3 || typeof m3 !== 'object') return { skip: 'not an incident object' };
  const attackType = ATTACK_TYPE[m3.attack_type];
  if (!attackType) return { skip: `attack type ${JSON.stringify(m3.attack_type)} is not an attack` };

  const s = m3.summary || {};
  const sources = Array.isArray(m3.sources) ? m3.sources.filter((x) => x === 'network' || x === 'wazuh') : [];
  const firstSeen = iso(m3.first_seen) || iso(m3.created_at);
  const evidence = Array.isArray(m3.evidence) ? m3.evidence : null;

  const alerts = evidence?.length
    ? evidence.map((a) => alertFrom(a, attackType))
    : (Array.isArray(m3.alert_ids) ? m3.alert_ids : []).map((id) => ({
      alert_id: String(id), source: sourceFromId(String(id), sources), detected_at: firstSeen, attack_type: attackType, source_ip: m3.src_ip,
    }));

  const rules = [...new Set(alerts.map((a) => a.rule_id).filter(Boolean))];
  const targets = Array.isArray(s.targets) ? s.targets.filter(isIPv4) : [];
  const ports = Array.isArray(s.ports) ? s.ports.map(port).filter((p) => p != null) : [];
  const score = num(m3.risk_score);
  const pcaps = [...new Set((evidence || []).map((a) => a.evidence?.pcap_file).filter(Boolean))];

  return {
    payload: {
      schema_version: '1.0',
      correlation_key: `analytics|${m3.incident_id}`,
      detected_at: firstSeen,
      attack_type: attackType,
      risk_score: score,
      detection_rule: (rules.join(' + ') || `ANALYTICS_${m3.attack_type}`).slice(0, 200),
      source_ip: m3.src_ip,
      destination_ip: targets[0],
      destination_port: ports.length === 1 ? ports[0] : undefined,
      confidence: num(s.confidence) != null && s.confidence >= 0 && s.confidence <= 1 ? s.confidence : undefined,
      metrics: {
        ...metricsFrom(s),
        ...(ports.length > 1 ? { ports_targeted: ports, distinct_ports: ports.length } : {}),
        ...(targets.length ? { affected_hosts: targets.length } : {}),
        ...(Array.isArray(m3.also_matched) && m3.also_matched.length ? { also_matched: m3.also_matched.join(', ') } : {}),
      },
      score_breakdown: m3.factors ? { ...m3.factors, ...(num(m3.bonus) ? { bonus: m3.bonus } : {}) } : undefined,
      // The backend's response policy then decides: 81+ blocks, 61-80 marks suspicious.
      recommended_response: score != null && score >= 61 ? 'BLOCK_IP' : 'NONE',
      alerts,
      evidence: pcaps.map((reference) => ({ type: 'PCAP', reference })),
    },
  };
}

// Translates and ingests each incident; one bad incident never stops the rest.
export function createAnalyticsIngest({ services }) {
  async function ingest(body) {
    const list = incidentsFromBody(body);
    if (!list.length) throw new ValidationError([{ field: 'incidents', message: "send Member 3's incidents: one incident, a list, or ingestAlerts()'s result" }]);
    if (list.length > MAX_BATCH) throw new ValidationError([{ field: 'incidents', message: `at most ${MAX_BATCH} per request` }]);

    const results = [];
    for (const m3 of list) {
      const id = m3?.incident_id ?? null;
      const { payload, skip } = toScoredIncident(m3);
      if (skip) { results.push({ incident_id: id, result: 'skipped', reason: skip }); continue; }
      try {
        const r = await services.ingestIncident(payload);
        results.push({ incident_id: id, result: r.created ? 'created' : 'merged', code: r.incident.code, risk_score: r.incident.risk_score, sources: r.incident.sources, auto_response: r.auto_response });
      } catch (err) {
        if (!(err instanceof ValidationError)) throw err;
        results.push({ incident_id: id, result: 'rejected', errors: err.errors });
      }
    }
    const count = (k) => results.filter((r) => r.result === k).length;
    return { created: count('created'), merged: count('merged'), skipped: count('skipped'), rejected: count('rejected'), results };
  }
  return { ingest };
}
