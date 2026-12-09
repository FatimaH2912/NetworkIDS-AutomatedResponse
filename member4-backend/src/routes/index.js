// All HTTP routes. Each route: authenticate -> requirePermission -> service call.
// The services re-check permissions too (defence in depth).
import express from 'express';
import rateLimit from 'express-rate-limit';
import { authenticate, requirePermission, requireIngestKey } from '../middleware/auth.js';
import { permissionsFor } from '../services/rbac.js';
import { createWazuhIngest } from '../services/wazuhIngest.js';
import { createAnalyticsIngest } from '../services/analyticsIngest.js';

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const intId = (req) => {
  const n = Number(req.params.id);
  if (!Number.isInteger(n) || n < 1) {
    const e = new Error('Invalid id.');
    e.status = 400;
    throw e;
  }
  return n;
};

export function buildRouter({ services, authProvider, config, store }) {
  const api = express.Router();
  const auth = authenticate(authProvider);
  const perm = (p) => requirePermission(services, p);

  // ------------------------------------------------------------- health
  api.get('/health', (req, res) => res.json({ ok: true, mode: config.mode, time: new Date().toISOString() }));

  // --------------------------------------------------------------- auth
  const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many login attempts. Try again in 15 minutes.' } });

  api.post('/auth/login', loginLimiter, wrap(async (req, res) => {
    const { email, password } = req.body || {};
    if (typeof email !== 'string' || typeof password !== 'string' || !email || !password) return res.status(400).json({ error: 'Email and password are required.' });
    const account = email.toLowerCase().trim().slice(0, 200);
    const lock = await services.loginLockout(account, req.ip);
    if (lock.locked) {
      await services.audit(null, 'USER_LOGIN_LOCKED', account, 'DENIED', { reason: lock.reason }, req.ip);
      res.set('Retry-After', String(lock.retryAfterSeconds));
      return res.status(429).json({ error: 'Too many failed sign-in attempts. Try again in 15 minutes, or reset your password.' });
    }
    const result = await authProvider.login(email, password);
    if (!result) {
      await services.audit(null, 'USER_LOGIN_FAILED', account, 'FAILURE', null, req.ip);
      return res.status(401).json({ error: 'Invalid email or password.' });
    }
    const { user, session } = result;
    await services.audit(user, 'USER_LOGIN', user.email, 'SUCCESS', null, req.ip);
    res.json({ session, user: { ...user, permissions: permissionsFor(user.role) } });
  }));

  api.post('/auth/refresh', wrap(async (req, res) => {
    const result = req.body?.refresh_token ? await authProvider.refresh(req.body.refresh_token) : null;
    if (!result) return res.status(401).json({ error: 'Session expired. Please sign in again.' });
    res.json({ session: result.session, user: { ...result.user, permissions: permissionsFor(result.user.role) } });
  }));

  api.post('/auth/logout', auth, wrap(async (req, res) => {
    await authProvider.logout(req.token);
    await services.audit(req.actor, 'USER_LOGOUT', req.actor.email, 'SUCCESS', null, req.ip);
    res.status(204).end();
  }));

  // Password reset. The answer is the same whether or not the email has an account,
  // so the endpoint can't be used to discover who has access.
  const resetLimit = (limit) => rateLimit({ windowMs: 15 * 60 * 1000, limit, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many reset requests. Try again in 15 minutes.' } });
  const RESET_SENT = { message: 'If that email has an account, a link to reset the password is on its way.' };

  api.post('/auth/forgot', resetLimit(5), wrap(async (req, res) => {
    const email = typeof req.body?.email === 'string' ? req.body.email.toLowerCase().trim() : '';
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) return res.status(400).json({ error: 'Enter a valid email address.' });
    if (authProvider.requestPasswordReset) await authProvider.requestPasswordReset(email, `${config.appUrl}/reset-password`);
    await services.audit(null, 'PASSWORD_RESET_REQUESTED', email, 'SUCCESS', null, req.ip);
    res.json(RESET_SENT);
  }));

  api.post('/auth/reset', resetLimit(10), wrap(async (req, res) => {
    const { access_token: token, password } = req.body || {};
    if (typeof token !== 'string' || !token) return res.status(400).json({ error: 'This reset link is invalid or has expired. Request a new one.' });
    if (typeof password !== 'string' || password.length < 10 || password.length > 128) {
      return res.status(400).json({ error: 'Use a password of at least 10 characters.', errors: [{ field: 'password', message: 'at least 10 characters' }] });
    }
    const user = authProvider.resetPassword ? await authProvider.resetPassword(token, password) : null;
    if (!user) {
      await services.audit(null, 'PASSWORD_RESET_FAILED', null, 'FAILURE', null, req.ip);
      return res.status(400).json({ error: 'This reset link is invalid or has expired. Request a new one.' });
    }
    await services.audit(user, 'PASSWORD_RESET', user.email, 'SUCCESS', null, req.ip);
    res.json({ message: 'Password updated. Sign in with your new password.' });
  }));

  api.get('/auth/me', auth, (req, res) => res.json({ user: { ...req.actor, permissions: permissionsFor(req.actor.role) } }));

  // ---------------------------------------------------------- dashboard
  api.get('/stats/overview', auth, perm('stats:view'), wrap(async (req, res) => res.json(await services.overview(req.actor))));
  api.get('/stats/analytics', auth, perm('stats:view'), wrap(async (req, res) => res.json(await services.analytics(req.actor, req.query))));

  // ---------------------------------------------------------- incidents
  api.get('/incidents', auth, perm('incidents:view'), wrap(async (req, res) => res.json(await services.listIncidents(req.actor, req.query))));
  api.get('/incidents/:id', auth, perm('incidents:view'), wrap(async (req, res) => res.json(await services.getIncident(req.actor, intId(req)))));
  api.get('/incidents/:id/evidence', auth, perm('evidence:view'), wrap(async (req, res) => res.json(await services.getEvidence(req.actor, intId(req)))));
  api.patch('/incidents/:id/status', auth, perm('incidents:update'), wrap(async (req, res) => res.json(await services.changeStatus(req.actor, intId(req), req.body))));

  // ---------------------------------------------------------- responses
  api.get('/responses', auth, perm('responses:view'), wrap(async (req, res) => res.json(await services.listResponses(req.actor))));
  api.get('/blocklist', auth, perm('responses:view'), wrap(async (req, res) => res.json(await services.listBlocklist(req.actor, req.query))));
  api.get('/watchlist', auth, perm('responses:view'), wrap(async (req, res) => res.json(await services.listWatchlist(req.actor))));
  api.post('/responses/block', auth, perm('responses:perform'), wrap(async (req, res) => res.status(201).json(await services.blockIp(req.actor, req.body))));
  api.post('/responses/unblock/:id', auth, perm('responses:perform'), wrap(async (req, res) => res.json(await services.unblockIp(req.actor, intId(req)))));
  api.post('/responses/mark-suspicious', auth, perm('responses:perform'), wrap(async (req, res) => res.status(201).json(await services.markSuspicious(req.actor, req.body))));


  // ------------------------------------------------------------ reports
  api.get('/reports/summary', auth, perm('reports:generate'), wrap(async (req, res) => res.json(await services.report(req.actor, req.query))));

  // -------------------------------------------------------------- rules
  api.get('/rules', auth, perm('rules:view'), wrap(async (req, res) => res.json(await services.listRules(req.actor))));
  api.patch('/rules/:id', auth, perm('rules:configure'), wrap(async (req, res) => res.json(await services.updateRule(req.actor, intId(req), req.body || {}))));

  // -------------------------------------------------------------- admin
  api.get('/users', auth, perm('users:manage'), wrap(async (req, res) => res.json(await services.listUsers(req.actor))));
  api.post('/users', auth, perm('users:manage'), wrap(async (req, res) => res.status(201).json(await services.createUser(req.actor, req.body))));
  api.post('/users/:id/invite', auth, perm('users:manage'), wrap(async (req, res) => res.json(await services.resendInvite(req.actor, req.params.id))));
  api.patch('/users/:id/role', auth, perm('users:manage'), wrap(async (req, res) => res.json(await services.changeRole(req.actor, req.params.id, req.body))));
  api.get('/audit-logs', auth, perm('audit:view'), wrap(async (req, res) => res.json(await services.listAudit(req.actor, req.query))));

  // -------------------------------------------------- Wazuh (Member 2's data)
  api.get('/wazuh/overview', auth, perm('wazuh:view'), wrap(async (req, res) => res.json(await services.wazuhOverview(req.actor))));
  api.get('/wazuh/alerts', auth, perm('wazuh:view'), wrap(async (req, res) => res.json(await services.listWazuhAlerts(req.actor, req.query))));

  // ----------------------------------------- machine ingest (Members 1-3, and Wazuh from Member 2)
  const ingest = express.Router();
  const wazuh = createWazuhIngest({ store, audit: services.audit });
  const analytics = createAnalyticsIngest({ services });
  ingest.use(requireIngestKey(config.ingestApiKey));
  ingest.post('/incidents', wrap(async (req, res) => {
    const result = await services.ingestIncident(req.body);
    res.status(result.created ? 201 : 200).json(result);
  }));
  // Member 3's incidents, in Member 3's own format (see src/services/analyticsIngest.js).
  ingest.post('/analytics-incidents', wrap(async (req, res) => res.json(await analytics.ingest(req.body))));
  ingest.post('/traffic', wrap(async (req, res) => res.json(await services.ingestTraffic(req.body?.buckets))));
  ingest.get('/rules', wrap(async (req, res) => res.json(await services.rulesForPipeline())));
  ingest.post('/wazuh/agents', wrap(async (req, res) => res.json(await wazuh.upsertAgents(req.body))));
  ingest.post('/wazuh/alerts', wrap(async (req, res) => res.json(await wazuh.ingestAlerts(req.body))));
  ingest.post('/wazuh/active-responses', wrap(async (req, res) => {
    const result = await wazuh.reportActiveResponse(req.body);
    res.status(result.matched ? 200 : 201).json(result);
  }));
  api.use('/ingest', ingest);

  return api;
}
