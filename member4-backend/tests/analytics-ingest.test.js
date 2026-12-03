// Member 3's incidents, sent in Member 3's own format to POST /api/ingest/analytics-incidents.
// The fixtures are real output of member3-analytics-evaluation, run on Members 1 and 2's
// sample alerts (plus one alert Wazuh also raised for Member 1's brute force).
import { test, describe, before } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { DEMO_PASSWORD } from '../mock-data/seed.js';
import { toScoredIncident, incidentsFromBody } from '../src/services/analyticsIngest.js';

const fixture = (name) => JSON.parse(readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8'));
const config = {
  mode: 'mock', jwtSecret: 'test-secret', ingestApiKey: 'test-ingest-key', corsOrigins: [], appUrl: 'http://dash.test',
  response: { allowedResponseCidrs: ['192.168.56.0/24'], autoBlockEnabled: true, autoBlockThreshold: 81, autoMarkThreshold: 61, defaultBlockMinutes: 60 },
};

async function setup() {
  const ctx = await createApp(config);
  const token = (await request(ctx.app).post('/api/auth/login').send({ email: 'analyst@ids.lab', password: DEMO_PASSWORD })).body.session.access_token;
  ctx.get = (u) => request(ctx.app).get(u).set('Authorization', `Bearer ${token}`);
  ctx.send = (b) => request(ctx.app).post('/api/ingest/analytics-incidents').set('X-Ingest-Key', 'test-ingest-key').send(b);
  return ctx;
}

describe('translating Member 3 incidents', () => {
  test('accepts ingestAlerts() output, a list, { incidents }, or one incident', () => {
    const result = fixture('ingest-result.json');
    const plain = result.incidents.map((x) => x.incident);
    assert.equal(incidentsFromBody(result).length, 5);
    assert.equal(incidentsFromBody(plain).length, 5);
    assert.equal(incidentsFromBody({ incidents: plain }).length, 5);
    assert.equal(incidentsFromBody(plain[0]).length, 1);
    assert.equal(incidentsFromBody({ nothing: true }).length, 0);
  });

  test('maps names and fields, keeping Wazuh details and PCAP references from evidence', () => {
    const list = fixture('incidents-with-evidence.json');
    const hv = toScoredIncident(list.find((i) => i.attack_type === 'HIGH_VOLUME' && i.sources.includes('network'))).payload;
    assert.equal(hv.attack_type, 'DOS'); // HIGH_VOLUME -> DOS
    assert.equal(hv.correlation_key.startsWith('analytics|INC-'), true);
    assert.deepEqual(hv.evidence, [{ type: 'PCAP', reference: 'evidence_003.pcap' }]);

    const corr = toScoredIncident(list.find((i) => i.correlated)).payload;
    const wz = corr.alerts.find((a) => a.source === 'wazuh');
    assert.equal(wz.wazuh_level, 10);
    assert.equal(wz.agent_id, '001');
    assert.match(wz.full_log, /Failed password/);
    assert.ok(corr.alerts.some((a) => a.source === 'network'));
    assert.match(corr.detection_rule, /NET-BRUTEFORCE/);
    assert.match(corr.detection_rule, /WAZUH-100120/);
  });

  test('without evidence, the alert ids say which side raised each alert', () => {
    const corr = fixture('ingest-result.json').incidents.map((x) => x.incident).find((i) => i.correlated);
    const sources = toScoredIncident(corr).payload.alerts.map((a) => a.source).sort();
    assert.deepEqual([...new Set(sources)], ['network', 'wazuh']);
  });

  test('NORMAL or unknown types are skipped, not stored', () => {
    assert.match(toScoredIncident({ incident_id: 'x', attack_type: 'NORMAL' }).skip, /not an attack/);
  });
});

describe('POST /api/ingest/analytics-incidents', () => {
  let ctx;
  before(async () => { ctx = await setup(); });

  test('needs the ingest key', async () => {
    assert.equal((await request(ctx.app).post('/api/ingest/analytics-incidents').send([])).status, 401);
  });

  test("Member 3's real output becomes dashboard incidents, with network/Wazuh sources", async () => {
    const r = await ctx.send(fixture('incidents-with-evidence.json'));
    assert.equal(r.status, 200);
    assert.equal(r.body.created, 5);
    assert.equal(r.body.rejected, 0, JSON.stringify(r.body.results.filter((x) => x.result === 'rejected')));

    const corr = r.body.results.find((x) => x.sources.length === 2);
    assert.deepEqual(corr.sources, ['network', 'wazuh']);
    const detail = await ctx.get(`/api/incidents/${(await ctx.get('/api/incidents?search=' + encodeURIComponent(corr.code))).body.items[0].id}`);
    assert.equal(detail.body.incident.attack_type, 'BRUTE_FORCE');
    assert.deepEqual(detail.body.alerts.map((a) => a.source).sort(), ['network', 'network', 'wazuh']);

    const hybrid = await ctx.get('/api/incidents?detection=HYBRID&limit=200');
    assert.ok(hybrid.body.items.some((i) => i.code === corr.code));
  });

  test('re-sending updates the same incident instead of duplicating it', async () => {
    const again = await ctx.send(fixture('ingest-result.json'));
    assert.equal(again.body.created, 0);
    assert.equal(again.body.merged, 5);
  });

  test('a high score triggers the backend response policy', async () => {
    const [base] = fixture('incidents-with-evidence.json');
    const hot = { ...base, incident_id: `INC-192.168.56.99-${Date.now()}`, src_ip: '192.168.56.99', risk_score: 90,
      evidence: base.evidence.map((a) => ({ ...a, alert_id: `${a.alert_id}-hot`, src_ip: '192.168.56.99' })) };
    const r = await ctx.send(hot);
    assert.equal(r.body.results[0].auto_response.action, 'BLOCK_IP');
    const mid = { ...hot, incident_id: `INC-192.168.56.98-${Date.now()}`, src_ip: '192.168.56.98', risk_score: 70,
      evidence: hot.evidence.map((a) => ({ ...a, alert_id: `${a.alert_id}-mid`, src_ip: '192.168.56.98' })) };
    assert.equal((await ctx.send(mid)).body.results[0].auto_response.action, 'MARK_SUSPICIOUS');
  });

  test('bad incidents are reported one by one; the rest still go in', async () => {
    const [good] = fixture('incidents-with-evidence.json');
    const r = await ctx.send([
      { ...good, incident_id: 'INC-bad', src_ip: 'not-an-ip' },
      { incident_id: 'INC-normal', attack_type: 'NORMAL' },
      { ...good, incident_id: `INC-ok-${Date.now()}` },
    ]);
    assert.equal(r.status, 200);
    assert.deepEqual(r.body.results.map((x) => x.result), ['rejected', 'skipped', 'created']);
    assert.ok(r.body.results[0].errors.some((e) => e.field === 'source_ip'));
    assert.equal((await ctx.send({ nothing: true })).status, 400);
  });
});
