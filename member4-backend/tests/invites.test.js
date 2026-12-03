// Adding real people: an administrator invites someone, they choose their own password from the
// link, and only then can they sign in. (Mock mode; Supabase mode uses Supabase's invite links.)
import { test, describe, before } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { DEMO_PASSWORD } from '../mock-data/seed.js';

const config = {
  mode: 'mock', jwtSecret: 'test-secret', ingestApiKey: 'k', corsOrigins: [], appUrl: 'http://dash.test',
  response: { allowedResponseCidrs: ['192.168.56.0/24'], autoBlockEnabled: true, autoBlockThreshold: 81, autoMarkThreshold: 61, defaultBlockMinutes: 60 },
};
const tokenFrom = (link) => new URLSearchParams(new URL(link).hash.slice(1)).get('access_token');

describe('invites', () => {
  let app; let admin; let analyst;
  const login = (email, password) => request(app).post('/api/auth/login').send({ email, password });
  before(async () => {
    ({ app } = await createApp(config));
    admin = (await login('admin@ids.lab', DEMO_PASSWORD)).body.session.access_token;
    analyst = (await login('analyst@ids.lab', DEMO_PASSWORD)).body.session.access_token;
  });
  const as = (t) => ({
    post: (u, b) => request(app).post(u).set('Authorization', `Bearer ${t}`).send(b),
    get: (u) => request(app).get(u).set('Authorization', `Bearer ${t}`),
  });

  test('an admin adds someone without a password and gets a one-time invite link', async () => {
    const r = await as(admin).post('/api/users', { name: 'Noor Fatima', email: 'Noor@Example.com', role: 'ANALYST' });
    assert.equal(r.status, 201);
    assert.equal(r.body.email, 'noor@example.com');
    assert.equal(r.body.role, 'ANALYST');
    assert.match(r.body.invite_link, /^http:\/\/dash\.test\/reset-password#access_token=.+&type=invite$/);
    assert.equal(r.body.password_hash, undefined);
    const audit = await as(admin).get('/api/audit-logs?action=USER_CREATED');
    assert.equal(audit.body.items[0].details.invited, true);
  });

  test("the invited person can't sign in until they choose a password from the link", async () => {
    const r = await as(admin).post('/api/users', { name: 'Ayesha', email: 'ayesha@example.com', role: 'VIEWER' });
    for (const pw of ['anything-at-all', DEMO_PASSWORD]) assert.equal((await login('ayesha@example.com', pw)).status, 401);
    const token = tokenFrom(r.body.invite_link);
    assert.equal((await request(app).get('/api/auth/me').set('Authorization', `Bearer ${token}`)).status, 401, 'an invite link is not a session');
    assert.equal((await request(app).post('/api/auth/reset').send({ access_token: token, password: 'my own long password' })).status, 200);
    const ok = await login('ayesha@example.com', 'my own long password');
    assert.equal(ok.status, 200);
    assert.equal(ok.body.user.role, 'VIEWER');
    assert.equal((await request(app).post('/api/auth/reset').send({ access_token: token, password: 'second try password' })).status, 400, 'the link works once');
  });

  test('an admin can make a new link for someone who has not signed in yet', async () => {
    const r = await as(admin).post('/api/users', { name: 'Fatima', email: 'fatima@example.com', role: 'ADMIN' });
    const again = await as(admin).post(`/api/users/${r.body.id}/invite`);
    assert.equal(again.status, 200);
    assert.notEqual(again.body.invite_link, r.body.invite_link);
    assert.equal((await request(app).post('/api/auth/reset').send({ access_token: tokenFrom(again.body.invite_link), password: 'fatima long password' })).status, 200);
    assert.equal((await login('fatima@example.com', 'fatima long password')).body.user.role, 'ADMIN');
    const audit = await as(admin).get('/api/audit-logs?action=USER_INVITE_SENT');
    assert.equal(audit.body.items[0].target, 'fatima@example.com');
  });

  test('only administrators can invite, and not themselves; bad input is refused', async () => {
    assert.equal((await as(analyst).post('/api/users', { name: 'X', email: 'x@example.com', role: 'VIEWER' })).status, 403);
    const users = (await as(admin).get('/api/users')).body;
    assert.equal((await as(analyst).post(`/api/users/${users[0].id}/invite`)).status, 403);
    const me = users.find((u) => u.email === 'admin@ids.lab');
    assert.equal((await as(admin).post(`/api/users/${me.id}/invite`)).status, 409);
    assert.equal((await as(admin).post('/api/users/999999/invite')).status, 404);
    assert.equal((await as(admin).post('/api/users', { name: 'Noor again', email: 'noor@example.com', role: 'VIEWER' })).status, 409);
    const bad = await as(admin).post('/api/users', { name: '', email: 'nope', role: 'BOSS', password: 'short' });
    assert.equal(bad.status, 400);
    assert.deepEqual(bad.body.errors.map((e) => e.field).sort(), ['email', 'name', 'password', 'role']);
  });

  test('a password can still be set directly (scripts and tests)', async () => {
    const r = await as(admin).post('/api/users', { name: 'Scripted', email: 'scripted@example.com', role: 'VIEWER', password: 'a long enough password' });
    assert.equal(r.status, 201);
    assert.equal(r.body.invite_link, undefined);
    assert.equal((await login('scripted@example.com', 'a long enough password')).status, 200);
  });
});
