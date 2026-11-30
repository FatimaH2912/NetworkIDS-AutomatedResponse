// Every call the dashboard makes (member5-dashboard/src/services/client.js) must reach a real
// route here. Renaming or removing a route the dashboard uses fails this test instead of
// breaking the dashboard silently. Routes are checked by calling them: anything but the
// router's own "Not found." means the route exists (400/403/409 from bad test input are fine).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { DEMO_PASSWORD } from '../mock-data/seed.js';

const clientFile = fileURLToPath(new URL('../../member5-dashboard/src/services/client.js', import.meta.url));

// Pulls `call('GET', `/incidents/${id}${qs(q)}`)`-style calls out of the client, plus the
// refresh request it makes with fetch().
function dashboardCalls(src) {
  const calls = [];
  for (const m of src.matchAll(/call\('([A-Z]+)',\s*[`']([^`']+)[`']/g)) {
    const path = m[2].replace(/\$\{qs\([^)]*\)\}/g, '').replace(/\$\{[^}]+\}/g, '1');
    calls.push({ method: m[1], path });
  }
  if (src.includes('/auth/refresh')) calls.push({ method: 'POST', path: '/auth/refresh' });
  return calls;
}

test('every API call the dashboard makes has a backend route', { skip: !existsSync(clientFile) && 'dashboard folder not present' }, async () => {
  const calls = dashboardCalls(readFileSync(clientFile, 'utf8'));
  assert.ok(calls.length >= 25, `expected the dashboard's API calls, found ${calls.length}`);

  const { app } = await createApp({
    mode: 'mock', jwtSecret: 'test-secret', ingestApiKey: 'k', corsOrigins: [], appUrl: 'http://dash.test',
    response: { allowedResponseCidrs: ['192.168.56.0/24'], autoBlockEnabled: true, autoBlockThreshold: 81, autoMarkThreshold: 61, defaultBlockMinutes: 60 },
  });
  const login = await request(app).post('/api/auth/login').send({ email: 'admin@ids.lab', password: DEMO_PASSWORD });
  const token = login.body.session.access_token;

  const missing = [];
  // Logout last: it ends the session the other calls use.
  calls.sort((a, b) => (a.path === '/auth/logout') - (b.path === '/auth/logout'));
  for (const { method, path } of calls) {
    const res = await request(app)[method.toLowerCase()](`/api${path}`).set('Authorization', `Bearer ${token}`).send({});
    if (res.status === 404 && res.body?.error === 'Not found.') missing.push(`${method} /api${path}`);
  }
  assert.deepEqual(missing, [], `the dashboard calls routes the backend doesn't have:\n${missing.join('\n')}`);
});
