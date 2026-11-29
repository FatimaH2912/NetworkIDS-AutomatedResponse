// The shared business logic the dashboard's demo mode runs (and Member 4's API can reuse).
import { describe, it, expect, beforeEach } from 'vitest';
import { buildSeed } from '../shared/seed.js';
import { createMemoryStore } from '../shared/memoryStore.js';
import { createServices } from '../shared/services.js';
import { can } from '../shared/rbac.js';
import { detectionModeOf, wazuhLevelBand } from '../shared/constants.js';

const ADMIN = { id: 1, name: 'Ayesha Admin', role: 'ADMIN' };
const ANALYST = { id: 2, name: 'Ali Analyst', role: 'ANALYST' };
const VIEWER = { id: 4, name: 'Vik Viewer', role: 'VIEWER' };

let svc;
beforeEach(() => { svc = createServices({ store: createMemoryStore(buildSeed(new Date())) }); });

const now = () => new Date().toISOString();
const scored = (alerts, extra = {}) => ({
  schema_version: '1.0', correlation_key: `t|${Math.random()}`, detected_at: now(), attack_type: 'BRUTE_FORCE', risk_score: 88,
  detection_rule: 'NET_BRUTE_FORCE', source_ip: '192.168.56.140', destination_ip: '192.168.56.20', recommended_response: 'BLOCK_IP', alerts, ...extra,
});
const netAlert = { alert_id: 'n-1', detected_at: now(), attack_type: 'BRUTE_FORCE', source_ip: '192.168.56.140' };
const wzAlert = { alert_id: 'w-1', source: 'wazuh', wazuh_level: 10, agent_id: '001', agent_name: 'ubuntu-target-01', detected_at: now(), attack_type: 'BRUTE_FORCE', source_ip: '192.168.56.140', full_log: 'sshd: Failed password' };

describe('detection source helpers', () => {
  it('names how an incident was detected', () => {
    expect(detectionModeOf(['network'])).toBe('NETWORK');
    expect(detectionModeOf(['wazuh'])).toBe('WAZUH');
    expect(detectionModeOf(['network', 'wazuh'])).toBe('HYBRID');
    expect(detectionModeOf(undefined)).toBe('NETWORK');
  });
  it('bands Wazuh levels the way Wazuh does', () => {
    expect([3, 7, 10, 12, 15].map(wazuhLevelBand)).toEqual(['low', 'medium', 'high', 'critical', 'critical']);
  });
});

describe('Wazuh views', () => {
  it('are for analysts and admins only', async () => {
    expect(can('ADMIN', 'wazuh:view') && can('ANALYST', 'wazuh:view')).toBe(true);
    expect(can('VIEWER', 'wazuh:view')).toBe(false);
    await expect(svc.wazuhOverview(VIEWER)).rejects.toMatchObject({ status: 403 });
    await expect(svc.listWazuhAlerts(VIEWER)).rejects.toMatchObject({ status: 403 });
  });

  it('overview lists every agent and counts their alerts', async () => {
    const o = await svc.wazuhOverview(ANALYST);
    expect(o.agents.map((a) => a.agent_id)).toEqual(['001', '002', '003', '004']);
    expect(o.summary.agents_total).toBe(4);
    expect(o.summary.agents_active).toBe(3);
    expect(o.agents.find((a) => a.agent_id === '004').status).toBe('DISCONNECTED');
    const levels = Object.values(o.by_level).reduce((a, b) => a + b, 0);
    expect(levels).toBe(o.summary.alerts_24h);
  });

  it('alert feed filters by level, agent and incident link', async () => {
    const high = await svc.listWazuhAlerts(ADMIN, { min_level: '10', limit: 200 });
    expect(high.total).toBeGreaterThan(0);
    expect(high.items.every((a) => a.wazuh_level >= 10)).toBe(true);
    const agent = await svc.listWazuhAlerts(ADMIN, { agent_id: '003', limit: 200 });
    expect(agent.items.every((a) => a.agent_id === '003')).toBe(true);
    const linked = await svc.listWazuhAlerts(ADMIN, { linked: 'true', limit: 200 });
    expect(linked.items.every((a) => a.incident_id && a.incident_code)).toBe(true);
    const all = await svc.listWazuhAlerts(ADMIN, { limit: 200 });
    expect(all.items.every((a) => a.source === 'wazuh')).toBe(true);
  });
});

describe('ingesting Wazuh alerts (Member 2)', () => {
  it('a network and a Wazuh alert make one correlated incident, and the block runs as a Wazuh Active Response', async () => {
    const r = await svc.ingestIncident(scored([netAlert, wzAlert]));
    expect(r.created).toBe(true);
    expect(r.incident.sources).toEqual(['network', 'wazuh']);
    expect(r.auto_response.action).toBe('BLOCK_IP');
    const ar = (await svc.wazuhOverview(ADMIN)).active_responses[0];
    expect(ar).toMatchObject({ command: 'firewall-drop', agent_id: '001', srcip: '192.168.56.140', status: 'EXECUTED', incident_id: r.incident.id });
    const detail = await svc.getIncident(ADMIN, r.incident.id);
    expect(detail.alerts.find((a) => a.source === 'wazuh')).toMatchObject({ wazuh_level: 10, agent_id: '001', full_log: 'sshd: Failed password' });
  });

  it('a later Wazuh alert merged into a network incident marks it as seen by both', async () => {
    const key = 'merge|BRUTE_FORCE|1';
    const first = await svc.ingestIncident(scored([netAlert], { correlation_key: key, risk_score: 40, recommended_response: 'NONE' }));
    expect(first.incident.sources).toEqual(['network']);
    const second = await svc.ingestIncident(scored([wzAlert], { correlation_key: key, risk_score: 40, recommended_response: 'NONE' }));
    expect(second.merged).toBe(true);
    expect(second.incident.sources).toEqual(['network', 'wazuh']);
  });

  it('rejects unknown sources and out-of-range Wazuh levels', async () => {
    await expect(svc.ingestIncident(scored([{ ...wzAlert, source: 'splunk', wazuh_level: 99 }])))
      .rejects.toMatchObject({ status: 400, errors: [{ field: 'alerts[0].source' }, { field: 'alerts[0].wazuh_level' }] });
  });
});

describe('incidents by detection source', () => {
  it('filters and counts network-only, Wazuh-only and correlated incidents', async () => {
    const a = await svc.analytics(ADMIN, { days: 90 });
    const counts = {};
    for (const mode of ['NETWORK', 'WAZUH', 'HYBRID']) counts[mode] = (await svc.listIncidents(ADMIN, { detection: mode, limit: 200 })).total;
    expect(counts).toEqual(a.by_detection);
    expect(counts.NETWORK + counts.WAZUH + counts.HYBRID).toBe(a.total);
    expect(counts.HYBRID).toBeGreaterThan(0);
  });

  it('viewers see the detection source but still no addresses', async () => {
    const inc = (await svc.listIncidents(VIEWER, { limit: 1 })).items[0];
    expect(inc.sources?.length).toBeGreaterThan(0);
    expect(inc.source_ip).toBeUndefined();
    expect(inc.redacted).toBe(true);
  });
});
