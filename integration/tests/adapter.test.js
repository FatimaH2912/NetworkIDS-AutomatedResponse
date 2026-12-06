'use strict';
// Tests for scripts/lib/adapter.js. Run: npm test   (no backend, no VMs needed)
const test = require('node:test');
const assert = require('node:assert/strict');
const A = require('../scripts/lib/adapter');

const m3Alert = (over = {}) => ({
  alert_id: 'alert-1', source: 'network', src_ip: '192.168.56.10', timestamp: '2026-12-02T10:15:30.000Z',
  dst_ips: ['192.168.56.20'], dst_ports: [22], protocol: 'tcp', event_count: 24, failed_auths: 0, bytes: 0, packets: 240,
  window_seconds: 30, distinct_ports: 0, rule_id: 'NET-BRUTEFORCE', raw_type: 'brute_force', evidence: { pcap_file: 'evidence_002.pcap' },
  detection_confidence: 0.7, description: '', ...over,
});
const m3Incident = (over = {}) => ({
  incident_id: 'INC-x', src_ip: '192.168.56.10', attack_type: 'HIGH_VOLUME', also_matched: [], risk_score: 85, risk_band: 'Critical',
  sources: ['network', 'wazuh'], correlated: true, first_seen: '2026-12-02T10:15:30.000Z', last_seen: '2026-12-02T10:16:00.000Z',
  alert_ids: ['alert-1'], factors: { type: 0.8 }, bonus: 10,
  summary: { targets: ['192.168.56.20'], ports: [80], attempts: 900, packets: 25200, bytes: 0, portCount: 1, packetsPerSec: 4200.44, eventsPerMin: 10, durationSec: 6, confidence: 0.9 }, ...over,
});

test('Member 3 HIGH_VOLUME becomes backend DOS; other types keep their name', () => {
  assert.equal(A.toBackendIncident(m3Incident(), [m3Alert()]).attack_type, 'DOS');
  for (const t of ['PORT_SCAN', 'BRUTE_FORCE', 'SUSPICIOUS']) assert.equal(A.toBackendIncident(m3Incident({ attack_type: t }), [m3Alert()]).attack_type, t);
  assert.throws(() => A.toBackendIncident(m3Incident({ attack_type: 'NORMAL' }), [m3Alert()]));
});

test('incident payload has every field the backend validator requires', () => {
  const b = A.toBackendIncident(m3Incident(), [m3Alert()]);
  assert.equal(b.schema_version, '1.0');
  assert.match(b.correlation_key, /^192\.168\.56\.10\|DOS\|\d+$/);
  assert.equal(b.detection_rule, 'NET-BRUTEFORCE');
  assert.equal(b.source_ip, '192.168.56.10');
  assert.equal(b.destination_ip, '192.168.56.20');
  assert.equal(b.destination_port, 80);
  assert.ok(Array.isArray(b.alerts) && b.alerts.length === 1);
  assert.equal(b.alerts[0].source_ip, '192.168.56.10');
  assert.equal(b.alerts[0].destination_port, 22);
  assert.deepEqual(b.evidence, [{ type: 'PCAP', reference: 'evidence_002.pcap' }]);
});

test('correlation_key is stable for one attack session (re-sending merges, not duplicates)', () => {
  const k1 = A.toBackendIncident(m3Incident(), [m3Alert()]).correlation_key;
  const k2 = A.toBackendIncident(m3Incident({ last_seen: '2026-12-02T10:19:00.000Z', risk_score: 90 }), [m3Alert()]).correlation_key;
  assert.equal(k1, k2);
  assert.notEqual(k1, A.toBackendIncident(m3Incident({ first_seen: '2026-12-02T11:00:00.000Z' }), [m3Alert()]).correlation_key);
});

test('recommended_response follows the same cut-offs as the backend (81 block, 61 mark)', () => {
  assert.equal(A.recommendedResponse(81), 'BLOCK_IP');
  assert.equal(A.recommendedResponse(80), 'MARK_SUSPICIOUS');
  assert.equal(A.recommendedResponse(61), 'MARK_SUSPICIOUS');
  assert.equal(A.recommendedResponse(60), 'NONE');
  assert.equal(A.recommendedResponse(55, { blockThreshold: 50 }), 'BLOCK_IP');
});

test('Wazuh alert fields move to the places the backend reads them', () => {
  const w = m3Alert({
    alert_id: 'WAZ-1', source: 'wazuh', rule_id: 'WAZUH-100120', raw_type: 'brute_force',
    evidence: { wazuh_rule_level: 10, agent_id: '001', agent_name: 'victim-01', full_log: 'sshd: Failed password', wazuh_rule_description: 'IDS: Brute force' },
  });
  const a = A.toBackendAlert(w, 'BRUTE_FORCE');
  assert.equal(a.wazuh_level, 10);
  assert.equal(a.agent_id, '001');
  assert.equal(a.full_log, 'sshd: Failed password');
  assert.equal(a.rule_name, 'IDS: Brute force');
  const inc = A.toBackendIncident(m3Incident({ attack_type: 'BRUTE_FORCE' }), [m3Alert(), w]);
  assert.ok(inc.evidence.some((e) => e.type === 'LOG' && e.reference === 'wazuh-alert:WAZ-1'));
});

test('a network alert never carries Wazuh-only fields, and bad IPs are dropped instead of failing the whole incident', () => {
  const a = A.toBackendAlert(m3Alert({ dst_ips: ['victim-01'] }), 'DOS');
  assert.equal(a.wazuh_level, undefined);
  assert.equal(a.destination_ip, undefined);
});

test('per-alert attack_type uses the detector label, falling back to the incident type', () => {
  assert.equal(A.toBackendAlert(m3Alert({ raw_type: 'high_volume' }), 'BRUTE_FORCE').attack_type, 'DOS');
  assert.equal(A.toBackendAlert(m3Alert({ raw_type: '' }), 'BRUTE_FORCE').attack_type, 'BRUTE_FORCE');
});

test('Member 1 alert ids are made unique per content, deterministic, and Wazuh ids are untouched', () => {
  const raw = [
    { alert_id: 'NET-0001', source: 'network', source_ip: '1.1.1.1', target: '2.2.2.2', rule_id: 'R', timestamp: 't1' },
    { alert_id: 'NET-0001', source: 'network', source_ip: '1.1.1.1', target: '2.2.2.2', rule_id: 'R', timestamp: 't2' },
    { alert_id: 'WAZ-9', source: 'wazuh', source_ip: '1.1.1.1', target: '2.2.2.2', rule_id: 'W', timestamp: 't1' },
  ];
  const out = A.stabilizeAlertIds(raw);
  assert.notEqual(out[0].alert_id, out[1].alert_id);
  assert.match(out[0].alert_id, /^NET-0001-[0-9a-f]{8}$/);
  assert.equal(out[2].alert_id, 'WAZ-9');
  assert.deepEqual(A.stabilizeAlertIds(A.stabilizeAlertIds(raw)), out); // applying twice changes nothing
});

test('Wazuh block result: completed -> EXECUTED; unblock events are not forwarded', () => {
  const r = { response_id: 'RSP-1', action: 'block', source_ip: '192.168.56.30', agent_id: '001', agent_name: 'victim-01', status: 'completed', timestamp: '2026-12-06T09:30:08Z' };
  const ac = A.toActiveResponse(r);
  assert.equal(ac.status, 'EXECUTED');
  assert.equal(ac.srcip, '192.168.56.30');
  assert.equal(ac.command, 'firewall-drop');
  assert.equal(ac.at, '2026-12-06T09:30:08Z');
  assert.equal(A.toActiveResponse({ ...r, status: 'failed' }).status, 'FAILED');
  assert.equal(A.toActiveResponse({ ...r, action: 'unblock' }), null);
  assert.equal(A.toActiveResponse({ ...r, source_ip: 'nope' }), null);
});

test('agents are collected once each, with address and latest keep-alive', () => {
  const alerts = [
    { target: '192.168.56.20', timestamp: '2026-12-06T09:30:00Z', evidence: { agent_id: '001', agent_name: 'victim-01' } },
    { target: '192.168.56.20', timestamp: '2026-12-06T09:35:00Z', evidence: { agent_id: '001', agent_name: 'victim-01' } },
  ];
  const agents = A.buildAgents(alerts, [{ agent_id: '002', agent_name: 'victim-02', timestamp: '2026-12-06T09:00:00Z' }]);
  assert.equal(agents.length, 2);
  assert.deepEqual(agents[0], { agent_id: '001', name: 'victim-01', status: 'ACTIVE', ip: '192.168.56.20', last_keepalive: '2026-12-06T09:35:00Z' });
});

test('traffic rows are summed into hourly buckets', () => {
  const t = Date.parse('2026-12-06T09:10:00Z') / 1000;
  const rows = [{ time: t, len: 60, src: 'a', dst: 'b', srcPort: 1, dstPort: 2, proto: 6 }, { time: t + 5, len: 40, src: 'a', dst: 'b', srcPort: 1, dstPort: 2, proto: 6 }, { time: t + 3700, len: 10, src: 'a', dst: 'b', srcPort: 9, dstPort: 2, proto: 6 }];
  const b = A.buildTrafficBuckets(rows);
  assert.equal(b.length, 2);
  assert.deepEqual(b[0], { bucket: '2026-12-06T09:00:00.000Z', packets: 2, bytes: 100, flows: 1 });
});
