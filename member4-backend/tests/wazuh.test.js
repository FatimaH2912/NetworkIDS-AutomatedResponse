// Wazuh (Member 2): the dashboard's Wazuh views, and the ingest endpoints Member 2's
// services call with the X-Ingest-Key header.
import { test, describe, before } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { DEMO_PASSWORD } from '../mock-data/seed.js';

const config = {
  mode: 'mock', jwtSecret: 'test-secret', ingestApiKey: 'test-ingest-key', corsOrigins: [], appUrl: 'http://dash.test',
  response: { allowedResponseCidrs: ['192.168.56.0/24'], autoBlockEnabled: true, autoBlockThreshold: 81, autoMarkThreshold: 61, defaultBlockMinutes: 60 },
};

async function setup() {
  const ctx = await createApp(config);
  const login = async (email) => (await request(ctx.app).post('/api/auth/login').send({ email, password: DEMO_PASSWORD })).body.session.access_token;
  const tokens = { admin: await login('admin@ids.lab'), analyst: await login('analyst@ids.lab'), viewer: await login('viewer@ids.lab') };
  ctx.get = (role, u) => request(ctx.app).get(u).set('Authorization', `Bearer ${tokens[role]}`);
  ctx.ingest = (u, b) => request(ctx.app).post(`/api/ingest${u}`).set('X-Ingest-Key', 'test-ingest-key').send(b);
  return ctx;
}
const now = () => new Date().toISOString();

describe('Wazuh views (dashboard)', () => {
  let ctx;
  before(async () => { ctx = await setup(); });

  test('analysts and admins get the overview; viewers are refused and the denial is audited', async () => {
    const r = await ctx.get('analyst', '/api/wazuh/overview');
    assert.equal(r.status, 200);
    assert.deepEqual(Object.keys(r.body).sort(), ['active_responses', 'agents', 'by_level', 'summary', 'top_rules']);
    assert.equal(r.body.summary.agents_total, 4);
    assert.equal((await ctx.get('admin', '/api/wazuh/alerts')).status, 200);
    for (const u of ['/api/wazuh/overview', '/api/wazuh/alerts']) assert.equal((await ctx.get('viewer', u)).status, 403);
    const audit = await ctx.get('admin', '/api/audit-logs?action=ACCESS_DENIED');
    assert.ok(audit.body.items.some((a) => a.target === 'GET /api/wazuh/overview'));
  });

  test('alert feed filters by level and agent and pages', async () => {
    const r = await ctx.get('analyst', '/api/wazuh/alerts?min_level=10&limit=5');
    assert.equal(r.status, 200);
    assert.ok(r.body.items.length <= 5);
    assert.ok(r.body.items.every((a) => a.wazuh_level >= 10 && a.source === 'wazuh'));
    const byAgent = await ctx.get('analyst', '/api/wazuh/alerts?agent_id=002&limit=200');
    assert.ok(byAgent.body.items.every((a) => a.agent_id === '002'));
  });

  test('incidents carry their sources and can be filtered by detection mode', async () => {
    const hybrid = await ctx.get('analyst', '/api/incidents?detection=HYBRID&limit=200');
    assert.ok(hybrid.body.total > 0);
    assert.ok(hybrid.body.items.every((i) => i.sources.includes('network') && i.sources.includes('wazuh')));
    const viewer = await ctx.get('viewer', '/api/incidents?limit=1');
    assert.ok(Array.isArray(viewer.body.items[0].sources));
    assert.equal(viewer.body.items[0].source_ip, undefined);
    const a = await ctx.get('analyst', '/api/stats/analytics?days=90');
    assert.deepEqual(Object.keys(a.body.by_detection), ['NETWORK', 'WAZUH', 'HYBRID']);
  });
});

describe('Wazuh ingest (Member 2)', () => {
  let ctx;
  before(async () => { ctx = await setup(); });

  test('every Wazuh ingest endpoint needs the ingest key', async () => {
    for (const u of ['/agents', '/alerts', '/active-responses']) {
      assert.equal((await request(ctx.app).post(`/api/ingest/wazuh${u}`).send({})).status, 401);
    }
  });

  test('agents are created, then updated by agent_id', async () => {
    const first = await ctx.ingest('/wazuh/agents', { agents: [{ agent_id: '005', name: 'kali-attacker', ip: '192.168.56.105', os: 'Kali 2024.4', status: 'ACTIVE', last_keepalive: now() }] });
    assert.equal(first.status, 200);
    assert.deepEqual(first.body, { created: 1, updated: 0 });
    const again = await ctx.ingest('/wazuh/agents', { agents: [{ agent_id: '005', name: 'kali-attacker', status: 'DISCONNECTED' }, { agent_id: '001', name: 'ubuntu-target-01', status: 'ACTIVE' }] });
    assert.deepEqual(again.body, { created: 0, updated: 2 });
    const o = await ctx.get('admin', '/api/wazuh/overview');
    const kali = o.body.agents.find((a) => a.agent_id === '005');
    assert.equal(kali.status, 'DISCONNECTED');
    assert.equal(kali.ip, '192.168.56.105'); // an update without ip keeps the stored one
    assert.equal(o.body.agents.find((a) => a.agent_id === '001').ip, '192.168.56.20');
    const bad = await ctx.ingest('/wazuh/agents', { agents: [{ agent_id: '', status: 'ONLINE', ip: '999.1.1.1' }] });
    assert.equal(bad.status, 400);
    assert.deepEqual(bad.body.errors.map((e) => e.field).sort(), ['agents[0].agent_id', 'agents[0].ip', 'agents[0].name', 'agents[0].status']);
  });

  test('stand-alone host alerts are stored once and show in the feed', async () => {
    const alert = { alert_id: '1764400000.4242', detected_at: now(), rule_id: '550', rule_name: 'Integrity checksum changed.', wazuh_level: 7, agent_id: '001', groups: ['ossec', 'syscheck'], full_log: "File '/etc/passwd' checksum changed." };
    const r = await ctx.ingest('/wazuh/alerts', { alerts: [alert, { ...alert }] });
    assert.equal(r.status, 200);
    assert.deepEqual(r.body, { stored: 1, duplicates: 1 });
    assert.deepEqual((await ctx.ingest('/wazuh/alerts', { alerts: [alert] })).body, { stored: 0, duplicates: 1 });
    const feed = await ctx.get('analyst', '/api/wazuh/alerts?search=etc/passwd&limit=50');
    const row = feed.body.items.find((a) => a.alert_id === alert.alert_id);
    assert.ok(row);
    assert.equal(row.agent_name, 'ubuntu-target-01'); // filled in from the agent
    assert.equal(row.incident_id, null);
    const bad = await ctx.ingest('/wazuh/alerts', { alerts: [{ alert_id: 'x', detected_at: 'yesterday', wazuh_level: 16, agent_id: '001', rule_id: '1', source: 'network' }] });
    assert.equal(bad.status, 400);
    assert.deepEqual(bad.body.errors.map((e) => e.field).sort(), ['alerts[0].detected_at', 'alerts[0].source', 'alerts[0].wazuh_level']);
    assert.equal((await ctx.ingest('/wazuh/alerts', { alerts: [] })).status, 400);
  });

  test('a correlated incident blocks the source, and Wazuh reports how the block went', async () => {
    const t = now();
    const inc = await ctx.ingest('/incidents', {
      schema_version: '1.0', correlation_key: `192.168.56.144|BRUTE_FORCE|${Date.now()}`, detected_at: t, attack_type: 'BRUTE_FORCE', risk_score: 90,
      detection_rule: 'NET_BRUTE_FORCE', source_ip: '192.168.56.144', destination_ip: '192.168.56.20', destination_port: 22, recommended_response: 'BLOCK_IP',
      alerts: [
        { alert_id: `net-${Date.now()}`, source: 'network', detected_at: t, attack_type: 'BRUTE_FORCE', source_ip: '192.168.56.144' },
        { alert_id: `wz-${Date.now()}`, source: 'wazuh', wazuh_level: 10, agent_id: '001', agent_name: 'ubuntu-target-01', detected_at: t, attack_type: 'BRUTE_FORCE', source_ip: '192.168.56.144', full_log: 'sshd: Failed password' },
      ],
    });
    assert.equal(inc.status, 201);
    assert.deepEqual(inc.body.incident.sources, ['network', 'wazuh']);
    assert.equal(inc.body.auto_response.action, 'BLOCK_IP');

    // The backend recorded the response on the attacked host's agent; Wazuh now reports the result.
    const report = await ctx.ingest('/wazuh/active-responses', { agent_id: '001', srcip: '192.168.56.144', status: 'FAILED', message: 'iptables: Permission denied' });
    assert.equal(report.status, 200);
    assert.equal(report.body.matched, true);
    assert.equal(report.body.active_response.incident_id, inc.body.incident.id);
    const ar = (await ctx.get('admin', '/api/wazuh/overview')).body.active_responses.find((x) => x.srcip === '192.168.56.144');
    assert.equal(ar.status, 'FAILED');
    assert.equal(ar.message, 'iptables: Permission denied');
    const audit = await ctx.get('admin', '/api/audit-logs?action=WAZUH_ACTIVE_RESPONSE');
    assert.equal(audit.body.items[0].result, 'FAILURE');

    // A block Wazuh ran on its own is stored as a new record.
    const own = await ctx.ingest('/wazuh/active-responses', { agent_id: '003', srcip: '192.168.56.199', status: 'EXECUTED', timeout_sec: 600 });
    assert.equal(own.status, 201);
    assert.equal(own.body.matched, false);
    assert.equal(own.body.active_response.agent_name, 'web-server-03');
    assert.equal((await ctx.ingest('/wazuh/active-responses', { agent_id: '003', srcip: 'nope', status: 'DONE' })).status, 400);
  });
});
