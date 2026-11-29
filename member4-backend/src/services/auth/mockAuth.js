// Mock-mode authentication: users live in the in-memory store, passwords are
// scrypt-hashed, sessions are short-lived HS256 JWTs. Same interface as supabaseAuth.
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import { DEMO_PASSWORD } from '../../../mock-data/seed.js';

const TOKEN_TTL_SECONDS = 8 * 3600;
const RESET_TTL_SECONDS = 3600;

export function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
}

function verifyPassword(password, stored) {
  if (!stored) return false;
  const [, saltHex, hashHex] = stored.split('$');
  const expected = Buffer.from(hashHex, 'hex');
  const actual = crypto.scryptSync(password, Buffer.from(saltHex, 'hex'), expected.length);
  return crypto.timingSafeEqual(expected, actual);
}

// Dummy hash so unknown emails take the same time as wrong passwords (no user enumeration).
const DUMMY_HASH = hashPassword(crypto.randomBytes(12).toString('hex'));

export async function createMockAuth({ store, secret }) {
  // Give seeded demo accounts the demo password.
  const demoHash = hashPassword(DEMO_PASSWORD);
  for (const u of await store.list('users')) {
    if (!u.password_hash) await store.update('users', u.id, { password_hash: demoHash });
  }

  const publicUser = ({ password_hash, token_version, ...u }) => u;
  const issue = (user) => {
    const token = jwt.sign({ sub: String(user.id), role: user.role, v: user.token_version || 0 }, secret, { algorithm: 'HS256', expiresIn: TOKEN_TTL_SECONDS });
    return { access_token: token, refresh_token: null, expires_at: Math.floor(Date.now() / 1000) + TOKEN_TTL_SECONDS };
  };

  return {
    kind: 'mock',
    async login(email, password) {
      const user = (await store.list('users', { email: String(email).toLowerCase().trim() }))[0];
      const ok = verifyPassword(String(password), user?.password_hash || DUMMY_HASH) && Boolean(user);
      if (!ok) return null;
      await store.update('users', user.id, { last_login_at: new Date().toISOString() });
      return { session: issue(user), user: publicUser(user) };
    },
    async verify(token) {
      try {
        const payload = jwt.verify(token, secret, { algorithms: ['HS256'] });
        if (payload.purpose) return null; // a reset link is not a session
        const user = await store.get('users', payload.sub);
        if (user && (payload.v ?? 0) !== (user.token_version || 0)) return null; // signed out by a password reset
        // Role is re-read from the store on every request so role changes apply immediately.
        return user ? publicUser(user) : null;
      } catch {
        return null;
      }
    },
    async refresh() {
      return null; // mock tokens are not refreshable; log in again
    },
    async logout() {},
    // No email in mock mode: the reset link is printed to the backend console.
    async requestPasswordReset(email, redirectTo) {
      const user = (await store.list('users', { email: String(email).toLowerCase().trim() }))[0];
      if (!user) return;
      const token = jwt.sign({ sub: String(user.id), purpose: 'password-reset', v: user.token_version || 0 }, secret, { algorithm: 'HS256', expiresIn: RESET_TTL_SECONDS });
      console.log(`[auth] password reset link for ${user.email}: ${redirectTo}#access_token=${token}&type=recovery`);
    },
    async resetPassword(token, password) {
      try {
        const payload = jwt.verify(token, secret, { algorithms: ['HS256'] });
        if (payload.purpose !== 'password-reset') return null;
        const user = await store.get('users', payload.sub);
        if (!user || (payload.v ?? 0) !== (user.token_version || 0)) return null; // each link works once
        // A new version ends every existing session and voids any other reset links.
        await store.update('users', user.id, { password_hash: hashPassword(password), token_version: (user.token_version || 0) + 1 });
        return publicUser(user);
      } catch {
        return null;
      }
    },
    async createUser({ name, email, password, role }) {
      return store.insert('users', { name, email, role, password_hash: hashPassword(password), last_login_at: null });
    },
  };
}
