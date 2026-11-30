// API tests. Run: npm test
// Covers proposal Test Case 5 (investigation), 6 (automated response) and 7 (RBAC),
// plus lifecycle rules, ingest auth/idempotency and audit logging.
import { test, describe, before } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { DEMO_PASSWORD } from '../mock-data/seed.js';

const baseConfig = (response = {}) => ({
  mode: 'mock', jwtSecret: 'test-secret', ingestApiKey: 'test-ingest-key', corsOrigins: [], appUrl: 'http://dash.test',
  response: { allowedResponseCidrs: ['192.168.56.0/24'], autoBlockEnabled: true, autoBlockThreshold: 81, defaultBlockMinutes: 60, ...response },
});

async function setup(response) {
  const ctx = await createApp(baseConfig(response));
  const login = async (email) => {
    const res = await request(ctx.app).post('/api/auth/login').send({ email, password: DEMO_PASSWORD });
    assert.equal(res.status, 200, `login ${email}`);
    return res.body.session.access_token;
  };
  ctx.tokens = { admin: await login('admin@ids.lab'), analyst: await login('analyst@ids.lab'), viewer: await login('viewer@ids.lab') };
  ctx.as = (role) => ({
    get: (u) => request(ctx.app).get(u).set('Authorization', `Bearer ${ctx.tokens[role]}`),
    post: (u, b) => request(ctx.app).post(u).set('Authorization', `Bearer ${ctx.tokens[role]}`).send(b),
    patch: (u, b) => request(ctx.app).patch(u).set('Authorization', `Bearer ${ctx.tokens[role]}`).send(b),
  });
  ctx.ingest = (u, b) => request(ctx.app).post(`/api/ingest${u}`).set('X-Ingest-Key', 'test-ingest-key').send(b);
  return ctx;
}

const scored = (over = {}) => {
  const t = new Date().toISOString();
  return {
    schema_version: '1.0', correlation_key: `192.168.56.150|PORT_SCAN|${Date.now()}`, detected_at: t,
    attack_type: 'PORT_SCAN', risk_score: 87, detection_rule: 'NET_PORT_SCAN', confidence: 0.92,
    source_ip: '192.168.56.150', destination_ip: '192.168.56.20', protocol: 'TCP', recommended_response: 'BLOCK_IP',
    metrics: { distinct_ports: 35, duration_sec: 8 },
    alerts: [{ alert_id: `net-${Math.random()}`, source: 'network', detected_at: t, attack_type: 'PORT_SCAN', source_ip: '192.168.56.150', destination_ip: '192.168.56.20' }],
    evidence: [{ type: 'PCAP', reference: 'pcaps/test.pcap', sha256: 'ab'.repeat(32) }],
    ...over,
  };
};

describe('authentication', () => {
  let ctx;
  before(async () => { ctx = await setup(); });

  test('rejects wrong password and logs USER_LOGIN_FAILED', async () => {
    const res = await request(ctx.app).post('/api/auth/login').send({ email: 'admin@ids.lab', password: 'wrong' });
    assert.equal(res.status, 401);
    const audit = await ctx.as('admin').get('/api/audit-logs?action=USER_LOGIN_FAILED');
    assert.ok(audit.body.items.some((a) => a.target === 'admin@ids.lab'));
  });

  test('requires a token', async () => {
    assert.equal((await request(ctx.app).get('/api/incidents')).status, 401);
    assert.equal((await request(ctx.app).get('/api/incidents').set('Authorization', 'Bearer garbage')).status, 401);
  });

  test('/auth/me returns role permissions', async () => {
    const res = await ctx.as('viewer').get('/api/auth/me');
    assert.equal(res.body.user.role, 'VIEWER');
    assert.ok(!res.body.user.permissions.includes('responses:perform'));
  });
});

describe('sign-in lockout (counted from the audit log)', () => {
  let ctx;
  before(async () => { ctx = await setup(); });

  test('5 failures lock the account, even with the right password; other accounts are unaffected', async () => {
    for (let i = 0; i < 5; i += 1) {
      assert.equal((await request(ctx.app).post('/api/auth/login').send({ email: 'Viewer@ids.lab', password: `wrong-${i}` })).status, 401);
    }
    const locked = await request(ctx.app).post('/api/auth/login').send({ email: 'viewer@ids.lab', password: DEMO_PASSWORD });
    assert.equal(locked.status, 429);
    assert.equal(locked.headers['retry-after'], '900');
    assert.equal((await request(ctx.app).post('/api/auth/login').send({ email: 'analyst@ids.lab', password: DEMO_PASSWORD })).status, 200);
    const audit = await ctx.as('admin').get('/api/audit-logs?action=USER_LOGIN_LOCKED');
    assert.ok(audit.body.items.some((a) => a.target === 'viewer@ids.lab' && a.result === 'DENIED'));
  });
});

describe('ingest hardening', () => {
  let ctx;
  before(async () => { ctx = await setup(); });

  test('severity always follows the score bands, whatever the pipeline sends', async () => {
    const res = await ctx.ingest('/incidents', scored({ risk_score: 90.6, severity: 'LOW', recommended_response: 'NONE' }));
    assert.equal(res.status, 201);
    assert.equal(res.body.incident.risk_score, 91);
    assert.equal(res.body.incident.severity, 'CRITICAL');
  });

  test('bad evidence is rejected with field errors; hashes and types are normalised', async () => {
    const bad = await ctx.ingest('/incidents', scored({ evidence: [{ type: 'VIDEO', reference: 'x', sha256: 'nothex' }] }));
    assert.equal(bad.status, 400);
    assert.ok(bad.body.errors.some((e) => e.field === 'evidence[0].type'));
    assert.ok(bad.body.errors.some((e) => e.field === 'evidence[0].sha256'));
    const ok = await ctx.ingest('/incidents', scored({ recommended_response: 'NONE', evidence: [{ type: 'pcap', reference: 'pcaps/upper.pcap', sha256: 'AB'.repeat(32) }] }));
    assert.equal(ok.status, 201);
    const ev = await ctx.as('analyst').get(`/api/incidents/${ok.body.incident.id}/evidence`);
    assert.equal(ev.body[0].type, 'PCAP');
    assert.equal(ev.body[0].sha256, 'ab'.repeat(32));
  });
});

describe('password reset', () => {
  let ctx;
  before(async () => { ctx = await setup(); });

  // Mock mode prints the reset link to the console instead of emailing it.
  async function requestLink(email) {
    const lines = [];
    const orig = console.log;
    console.log = (...a) => { lines.push(a.join(' ')); };
    try {
      return { res: await request(ctx.app).post('/api/auth/forgot').send({ email }), lines };
    } finally { console.log = orig; }
  }

  test('same answer for known and unknown emails; only real accounts get a link', async () => {
    const known = await requestLink('viewer@ids.lab');
    const unknown = await requestLink('nobody@ids.lab');
    assert.equal(known.res.status, 200);
    assert.deepEqual(known.res.body, unknown.res.body);
    assert.ok(known.lines.some((l) => l.includes('http://dash.test/reset-password#access_token=')));
    assert.ok(!unknown.lines.some((l) => l.includes('reset-password')));
    assert.equal((await request(ctx.app).post('/api/auth/forgot').send({ email: 'not-an-email' })).status, 400);
  });

  test('the link sets a new password; old password stops working; audited', async () => {
    const { lines } = await requestLink('viewer@ids.lab');
    const token = /access_token=([^&\s]+)/.exec(lines.join('\n'))[1];
    assert.equal((await request(ctx.app).post('/api/auth/reset').send({ access_token: token, password: 'short' })).status, 400);
    const ok = await request(ctx.app).post('/api/auth/reset').send({ access_token: token, password: 'a-brand-new-passw0rd' });
    assert.equal(ok.status, 200);
    // single use, and the old session is signed out
    assert.equal((await request(ctx.app).post('/api/auth/reset').send({ access_token: token, password: 'yet-another-passw0rd' })).status, 400);
    assert.equal((await ctx.as('viewer').get('/api/auth/me')).status, 401);
    assert.equal((await request(ctx.app).post('/api/auth/login').send({ email: 'viewer@ids.lab', password: DEMO_PASSWORD })).status, 401);
    assert.equal((await request(ctx.app).post('/api/auth/login').send({ email: 'viewer@ids.lab', password: 'a-brand-new-passw0rd' })).status, 200);
    const audit = await ctx.as('admin').get('/api/audit-logs?action=PASSWORD_RESET');
    assert.ok(audit.body.items.some((a) => a.target === 'viewer@ids.lab'));
  });

  test('a session token cannot reset a password, and a reset token is not a session', async () => {
    const session = await request(ctx.app).post('/api/auth/reset').send({ access_token: ctx.tokens.analyst, password: 'another-long-password' });
    assert.equal(session.status, 400);
    const { lines } = await requestLink('analyst@ids.lab');
    const token = /access_token=([^&\s]+)/.exec(lines.join('\n'))[1];
    assert.equal((await request(ctx.app).get('/api/incidents').set('Authorization', `Bearer ${token}`)).status, 401);
    assert.equal((await request(ctx.app).post('/api/auth/reset').send({ access_token: 'garbage', password: 'another-long-password' })).status, 400);
  });
});

describe('Test Case 7: role-based access control', () => {
  let ctx;
  before(async () => { ctx = await setup(); });

  const matrix = [
    // [method, url, body, admin, analyst, viewer]
    ['get', '/api/stats/overview', null, 200, 200, 200],
    ['get', '/api/incidents', null, 200, 200, 200],
    ['get', '/api/incidents/1/evidence', null, 200, 200, 403],
    ['get', '/api/reports/summary', null, 200, 200, 403],
    ['get', '/api/blocklist', null, 200, 200, 403],
    ['get', '/api/rules', null, 200, 200, 403],
    ['get', '/api/users', null, 200, 403, 403],
    ['get', '/api/audit-logs', null, 200, 403, 403],
    ['post', '/api/responses/mark-suspicious', { ip: '192.168.56.199' }, 201, 403, 403],
    ['patch', '/api/rules/1', { threshold: 20 }, 200, 403, 403],
  ];
  for (const [method, url, body, ...expected] of matrix) {
    test(`${method.toUpperCase()} ${url}`, async () => {
      for (const [i, role] of ['admin', 'analyst', 'viewer'].entries()) {
        const res = await ctx.as(role)[method](url, body);
        assert.equal(res.status, expected[i], `${role} ${method} ${url} -> ${res.status} ${JSON.stringify(res.body).slice(0, 120)}`);
      }
    });
  }

  test('denials are written to the audit log', async () => {
    await ctx.as('viewer').post('/api/responses/block', { ip: '192.168.56.199' });
    const audit = await ctx.as('admin').get('/api/audit-logs?action=ACCESS_DENIED');
    assert.ok(audit.body.items.some((a) => a.user_name === 'Vik Viewer' && a.target.includes('/responses/block')));
  });

  test('viewers receive redacted incidents (no IPs, rule or evidence)', async () => {
    const list = await ctx.as('viewer').get('/api/incidents?limit=5');
    for (const inc of list.body.items) {
      assert.equal(inc.redacted, true);
      assert.equal(inc.source_ip, undefined);
      assert.equal(inc.detection_rule, undefined);
    }
    const one = await ctx.as('viewer').get('/api/incidents/1');
    assert.equal(one.body.incident.source_ip, undefined);
    assert.equal(one.body.evidence, undefined);
    const analytics = await ctx.as('viewer').get('/api/stats/analytics');
    assert.deepEqual(analytics.body.top_sources, []);
  });

  test('role change takes effect immediately and cannot target yourself', async () => {
    const users = (await ctx.as('admin').get('/api/users')).body;
    const sara = users.find((u) => u.email === 'sara@ids.lab');
    assert.equal((await ctx.as('admin').patch(`/api/users/${sara.id}/role`, { role: 'VIEWER' })).status, 200);
    const admin = users.find((u) => u.email === 'admin@ids.lab');
    assert.equal((await ctx.as('admin').patch(`/api/users/${admin.id}/role`, { role: 'VIEWER' })).status, 409);
  });
});

describe('Test Case 5: incident investigation and lifecycle', () => {
  let ctx;
  before(async () => { ctx = await setup(); });

  test('analyst sees full incident with alerts, evidence and timeline; view is audited', async () => {
    const res = await ctx.as('analyst').get('/api/incidents/1');
    assert.equal(res.status, 200);
    assert.ok(res.body.incident.source_ip);
    assert.ok(Array.isArray(res.body.alerts) && res.body.alerts.length > 0);
    assert.ok(Array.isArray(res.body.timeline) && res.body.timeline.length > 0);
    const audit = await ctx.as('admin').get('/api/audit-logs?action=INCIDENT_VIEWED');
    assert.ok(audit.body.items.some((a) => a.target === res.body.incident.code && a.user_name === 'Ali Analyst'));
  });

  test('enforces allowed status transitions', async () => {
    const created = await ctx.ingest('/incidents', scored({ risk_score: 40, recommended_response: 'NONE' }));
    const id = created.body.incident.id;
    assert.equal(created.body.incident.status, 'NEW');
    assert.equal((await ctx.as('analyst').patch(`/api/incidents/${id}/status`, { status: 'RESOLVED' })).status, 409);
    const inv = await ctx.as('analyst').patch(`/api/incidents/${id}/status`, { status: 'INVESTIGATING', note: 'looking' });
    assert.equal(inv.status, 200);
    assert.equal(inv.body.assigned_to, 'Ali Analyst');
    assert.equal((await ctx.as('analyst').patch(`/api/incidents/${id}/status`, { status: 'RESOLVED' })).status, 200);
    assert.equal((await ctx.as('analyst').patch(`/api/incidents/${id}/status`, { status: 'BOGUS' })).status, 400);
    assert.equal((await ctx.as('viewer').patch(`/api/incidents/${id}/status`, { status: 'INVESTIGATING' })).status, 403);
  });

  test('rejects non-numeric ids', async () => {
    assert.equal((await ctx.as('analyst').get('/api/incidents/abc')).status, 400);
    assert.equal((await ctx.as('analyst').get('/api/incidents/999999')).status, 404);
  });
});

describe('ingest API (Members 1-3)', () => {
  let ctx;
  before(async () => { ctx = await setup(); });

  test('requires the ingest key', async () => {
    assert.equal((await request(ctx.app).post('/api/ingest/incidents').send(scored())).status, 401);
    assert.equal((await request(ctx.app).post('/api/ingest/incidents').set('X-Ingest-Key', 'nope').send(scored())).status, 401);
  });

  test('validates payloads with field-level errors', async () => {
    const res = await ctx.ingest('/incidents', { ...scored(), source_ip: '999.1.1.1', risk_score: 140 });
    assert.equal(res.status, 400);
    const fields = res.body.errors.map((e) => e.field);
    assert.ok(fields.includes('source_ip') && fields.includes('risk_score'));
  });

  test('merges alerts for the same correlation key into one incident', async () => {
    const key = '192.168.56.160|BRUTE_FORCE|1';
    const t = new Date().toISOString();
    const a = await ctx.ingest('/incidents', scored({ correlation_key: key, source_ip: '192.168.56.160', attack_type: 'BRUTE_FORCE', risk_score: 55, recommended_response: 'NONE', alerts: [{ alert_id: 'n-1', source: 'network', detected_at: t, attack_type: 'BRUTE_FORCE', source_ip: '192.168.56.160' }] }));
    assert.equal(a.status, 201);
    const b = await ctx.ingest('/incidents', scored({ correlation_key: key, source_ip: '192.168.56.160', attack_type: 'BRUTE_FORCE', risk_score: 70, recommended_response: 'NONE', alerts: [{ alert_id: 'n-2', source: 'network', detected_at: t, attack_type: 'BRUTE_FORCE', source_ip: '192.168.56.160' }] }));
    assert.equal(b.status, 200);
    assert.equal(b.body.merged, true);
    assert.equal(b.body.incident.id, a.body.incident.id);
    assert.equal(b.body.incident.risk_score, 70);
    // re-sending the same alert does not duplicate it
    await ctx.ingest('/incidents', scored({ correlation_key: key, source_ip: '192.168.56.160', attack_type: 'BRUTE_FORCE', risk_score: 70, recommended_response: 'NONE', alerts: [{ alert_id: 'n-2', source: 'network', detected_at: t, attack_type: 'BRUTE_FORCE', source_ip: '192.168.56.160' }] }));
    const detail = await ctx.as('analyst').get(`/api/incidents/${a.body.incident.id}`);
    assert.equal(detail.body.alerts.length, 2);
  });

  test('pipeline can fetch enabled rule thresholds', async () => {
    const res = await request(ctx.app).get('/api/ingest/rules').set('X-Ingest-Key', 'test-ingest-key');
    assert.equal(res.status, 200);
    assert.ok(res.body.some((r) => r.key === 'NET_PORT_SCAN' && r.threshold > 0));
  });
});

describe('Test Case 6: automated response', () => {
  test('critical incident auto-blocks the source, contains the incident and audits it', async () => {
    const ctx = await setup();
    const res = await ctx.ingest('/incidents', scored({ risk_score: 92, correlation_key: 'auto-1' }));
    assert.equal(res.body.auto_response.action, 'BLOCK_IP');
    assert.equal(res.body.incident.status, 'CONTAINED');
    assert.match(res.body.incident.response_taken, /blocked/);
    const bl = await ctx.as('analyst').get('/api/blocklist?status=ACTIVE');
    assert.ok(bl.body.some((b) => b.ip === '192.168.56.150'));
    const audit = await ctx.as('admin').get('/api/audit-logs?action=IP_BLOCKED');
    assert.ok(audit.body.items.some((a) => a.target === '192.168.56.150' && a.user_name === 'system'));
  });

  test('below threshold: no automatic block', async () => {
    const ctx = await setup();
    const res = await ctx.ingest('/incidents', scored({ risk_score: 60, correlation_key: 'auto-2' }));
    assert.equal(res.body.auto_response.action, 'NONE');
    assert.equal(res.body.incident.status, 'NEW');
  });

  test('high risk: source is marked suspicious automatically, once', async () => {
    const ctx = await setup();
    const first = await ctx.ingest('/incidents', scored({ risk_score: 72, correlation_key: 'auto-mark', recommended_response: 'MARK_SUSPICIOUS', source_ip: '192.168.56.160' }));
    assert.equal(first.body.auto_response.action, 'MARK_SUSPICIOUS');
    const again = await ctx.ingest('/incidents', scored({ risk_score: 74, correlation_key: 'auto-mark-2', recommended_response: 'MARK_SUSPICIOUS', source_ip: '192.168.56.160' }));
    assert.equal(again.body.auto_response.action, 'NONE');
    const watch = await ctx.as('analyst').get('/api/watchlist');
    assert.equal(watch.body.filter((w) => w.ip === '192.168.56.160').length, 1);
    const block = await ctx.as('analyst').get('/api/blocklist?status=ACTIVE');
    assert.ok(!block.body.some((b) => b.ip === '192.168.56.160'));
  });

  test('never blocks outside the designated test networks', async () => {
    const ctx = await setup();
    const res = await ctx.ingest('/incidents', scored({ risk_score: 99, source_ip: '8.8.8.8', correlation_key: 'auto-3', alerts: [{ alert_id: 'x', source: 'network', detected_at: new Date().toISOString(), attack_type: 'PORT_SCAN', source_ip: '8.8.8.8' }] }));
    assert.equal(res.body.auto_response.action, 'NONE');
    const manual = await ctx.as('admin').post('/api/responses/block', { ip: '8.8.8.8' });
    assert.equal(manual.status, 422);
  });

  test('admin manual block/unblock with audit trail', async () => {
    const ctx = await setup();
    const block = await ctx.as('admin').post('/api/responses/block', { ip: '192.168.56.201', duration_minutes: 30, reason: 'manual test' });
    assert.equal(block.status, 201);
    assert.equal(block.body.status, 'ACTIVE');
    assert.equal((await ctx.as('admin').post('/api/responses/block', { ip: '192.168.56.201' })).status, 409);
    const unblock = await ctx.as('admin').post(`/api/responses/unblock/${block.body.id}`);
    assert.equal(unblock.body.status, 'REMOVED');
    const audit = await ctx.as('admin').get('/api/audit-logs?action=IP_BLOCKED,IP_UNBLOCKED');
    assert.ok(audit.body.items.filter((a) => a.target === '192.168.56.201').length >= 2);
  });
});
