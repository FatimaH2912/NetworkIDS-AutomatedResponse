// Dependency-free validation for data arriving from the detection pipeline
// (Members 1-3) and from the dashboard. Returns { value, errors }.
import { ATTACK_TYPES, STATUSES, ROLES } from './constants.js';

export class ValidationError extends Error {
  constructor(errors) {
    super('Validation failed');
    this.status = 400;
    this.errors = errors;
  }
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
export const isIPv4 = (s) => typeof s === 'string' && IPV4.test(s);
const isPort = (n) => Number.isInteger(n) && n >= 0 && n <= 65535;
const isIsoDate = (s) => typeof s === 'string' && !Number.isNaN(Date.parse(s));
const str = (s, max = 200) => typeof s === 'string' && s.length > 0 && s.length <= max;

function check(errors, cond, field, msg) {
  if (!cond) errors.push({ field, message: msg });
}

// Detection alert: from the network rule engine on traffic extracted with TShark (Member 1),
// or from Member 2's Wazuh ingestion service (source = 'wazuh').
export function validateAlert(a, path = 'alert') {
  const e = [];
  if (!a || typeof a !== 'object') return [{ field: path, message: 'must be an object' }];
  check(e, str(a.alert_id, 100), `${path}.alert_id`, 'required string');
  if (a.source != null) check(e, ['network', 'wazuh'].includes(a.source), `${path}.source`, "'network' or 'wazuh'");
  if (a.wazuh_level != null) check(e, Number.isInteger(a.wazuh_level) && a.wazuh_level >= 0 && a.wazuh_level <= 15, `${path}.wazuh_level`, 'integer 0-15');
  if (a.agent_id != null) check(e, str(a.agent_id, 20), `${path}.agent_id`, 'string up to 20 chars');
  check(e, isIsoDate(a.detected_at), `${path}.detected_at`, 'ISO-8601 timestamp required');
  check(e, ATTACK_TYPES.includes(a.attack_type), `${path}.attack_type`, `one of ${ATTACK_TYPES.join(', ')}`);
  check(e, isIPv4(a.source_ip), `${path}.source_ip`, 'IPv4 address required');
  if (a.destination_ip != null) check(e, isIPv4(a.destination_ip), `${path}.destination_ip`, 'IPv4 address');
  if (a.source_port != null) check(e, isPort(a.source_port), `${path}.source_port`, '0-65535');
  if (a.destination_port != null) check(e, isPort(a.destination_port), `${path}.destination_port`, '0-65535');
  if (a.confidence != null) check(e, typeof a.confidence === 'number' && a.confidence >= 0 && a.confidence <= 1, `${path}.confidence`, 'number 0-1');
  return e;
}

// Scored incident produced by Member 3 and POSTed to /api/ingest/incidents.
export function validateScoredIncident(x) {
  const e = [];
  if (!x || typeof x !== 'object') throw new ValidationError([{ field: 'body', message: 'must be an object' }]);
  check(e, x.schema_version === '1.0', 'schema_version', "must be '1.0'");
  check(e, str(x.correlation_key, 200), 'correlation_key', 'required string');
  check(e, isIsoDate(x.detected_at), 'detected_at', 'ISO-8601 timestamp required');
  check(e, ATTACK_TYPES.includes(x.attack_type), 'attack_type', `one of ${ATTACK_TYPES.join(', ')}`);
  check(e, Number.isFinite(x.risk_score) && x.risk_score >= 0 && x.risk_score <= 100, 'risk_score', 'number 0-100');
  check(e, str(x.detection_rule, 200), 'detection_rule', 'required string');
  check(e, isIPv4(x.source_ip), 'source_ip', 'IPv4 address required');
  if (x.destination_ip != null) check(e, isIPv4(x.destination_ip), 'destination_ip', 'IPv4 address');
  if (x.source_port != null) check(e, isPort(x.source_port), 'source_port', '0-65535');
  if (x.destination_port != null) check(e, isPort(x.destination_port), 'destination_port', '0-65535');
  if (x.confidence != null) check(e, typeof x.confidence === 'number' && x.confidence >= 0 && x.confidence <= 1, 'confidence', 'number 0-1');
  check(e, Array.isArray(x.alerts) && x.alerts.length > 0, 'alerts', 'non-empty array of detection alerts');
  if (Array.isArray(x.alerts)) x.alerts.forEach((a, i) => e.push(...validateAlert(a, `alerts[${i}]`)));
  if (x.evidence != null) {
    check(e, Array.isArray(x.evidence), 'evidence', 'array');
    if (Array.isArray(x.evidence)) x.evidence.forEach((ev, i) => {
      const p = `evidence[${i}]`;
      if (!ev || typeof ev !== 'object') return e.push({ field: p, message: 'must be an object' });
      check(e, str(ev.reference, 300), `${p}.reference`, 'required string, up to 300 chars');
      if (ev.type != null) check(e, ['PCAP', 'LOG', 'OTHER'].includes(String(ev.type).toUpperCase()), `${p}.type`, 'PCAP | LOG | OTHER');
      if (ev.sha256 != null) check(e, typeof ev.sha256 === 'string' && /^[0-9a-fA-F]{64}$/.test(ev.sha256), `${p}.sha256`, '64 hex characters');
      if (ev.size_bytes != null) check(e, Number.isInteger(ev.size_bytes) && ev.size_bytes >= 0, `${p}.size_bytes`, 'non-negative integer');
      if (ev.captured_at != null) check(e, isIsoDate(ev.captured_at), `${p}.captured_at`, 'ISO-8601 timestamp');
    });
  }
  if (x.recommended_response != null) check(e, ['BLOCK_IP', 'MARK_SUSPICIOUS', 'NONE'].includes(x.recommended_response), 'recommended_response', 'BLOCK_IP | MARK_SUSPICIOUS | NONE');
  if (e.length) throw new ValidationError(e);
  return x;
}

export function validateStatusChange(body) {
  const e = [];
  check(e, STATUSES.includes(body?.status), 'status', `one of ${STATUSES.join(', ')}`);
  if (body?.note != null) check(e, typeof body.note === 'string' && body.note.length <= 1000, 'note', 'string up to 1000 chars');
  if (e.length) throw new ValidationError(e);
  return { status: body.status, note: body.note?.trim() || null };
}

export function validateBlock(body) {
  const e = [];
  check(e, isIPv4(body?.ip), 'ip', 'IPv4 address required');
  if (body?.incident_id != null) check(e, Number.isInteger(body.incident_id), 'incident_id', 'integer');
  if (body?.duration_minutes != null) check(e, Number.isInteger(body.duration_minutes) && body.duration_minutes > 0 && body.duration_minutes <= 10080, 'duration_minutes', '1-10080');
  if (body?.reason != null) check(e, typeof body.reason === 'string' && body.reason.length <= 500, 'reason', 'string up to 500 chars');
  if (e.length) throw new ValidationError(e);
  return { ip: body.ip, incident_id: body.incident_id ?? null, duration_minutes: body.duration_minutes ?? 60, reason: body.reason?.trim() || null };
}

export function validateNewUser(body) {
  const e = [];
  check(e, str(body?.name, 100), 'name', 'required, up to 100 chars');
  check(e, typeof body?.email === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(body.email), 'email', 'valid email required');
  check(e, ROLES.includes(body?.role), 'role', `one of ${ROLES.join(', ')}`);
  // No password: the person is invited and chooses their own from the link. A password is
  // still accepted (at least 10 characters) for scripts and tests.
  if (body?.password != null && body.password !== '') check(e, typeof body.password === 'string' && body.password.length >= 10, 'password', 'at least 10 characters');
  if (e.length) throw new ValidationError(e);
  const out = { name: body.name.trim(), email: body.email.toLowerCase().trim(), role: body.role };
  if (body.password) out.password = body.password;
  return out;
}
