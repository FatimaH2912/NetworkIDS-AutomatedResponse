import crypto from 'node:crypto';
import { can } from '../services/rbac.js';

const clientIp = (req) => req.ip;

// Authenticates the bearer token and attaches req.actor = { id, name, email, role }.
export function authenticate(authProvider) {
  return async (req, res, next) => {
    try {
      const header = req.get('authorization') || '';
      const token = header.startsWith('Bearer ') ? header.slice(7).trim() : null;
      if (!token) return res.status(401).json({ error: 'Authentication required.' });
      const user = await authProvider.verify(token);
      if (!user) return res.status(401).json({ error: 'Session is invalid or has expired.' });
      req.token = token;
      req.actor = { id: user.id, name: user.name, email: user.email, role: user.role };
      next();
    } catch (err) {
      next(err);
    }
  };
}

// Backend RBAC check (proposal section 19). Denials are written to the audit log.
export function requirePermission(services, permission) {
  return async (req, res, next) => {
    if (req.actor && can(req.actor.role, permission)) return next();
    try {
      await services.audit(req.actor, 'ACCESS_DENIED', `${req.method} ${req.baseUrl}${req.path}`, 'DENIED', { permission }, clientIp(req));
    } catch { /* never block the response on audit failure */ }
    res.status(403).json({ error: 'You do not have permission to perform this action.', permission });
  };
}

// Machine-to-machine auth for the detection pipeline (Members 1-3).
export function requireIngestKey(expectedKey) {
  const expected = Buffer.from(expectedKey || '');
  return (req, res, next) => {
    const given = Buffer.from(req.get('x-ingest-key') || '');
    const ok = expected.length > 0 && given.length === expected.length && crypto.timingSafeEqual(given, expected);
    if (!ok) return res.status(401).json({ error: 'Invalid or missing X-Ingest-Key header.' });
    next();
  };
}
