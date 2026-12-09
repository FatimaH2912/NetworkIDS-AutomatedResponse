// Supabase Auth: the backend signs users in with the anon key and verifies every
// bearer token with Supabase. Roles live in public.users (not in the JWT), so an
// administrator's role change takes effect on the user's next request.
import { createClient } from '@supabase/supabase-js';

// Only a session that came from an email link Supabase sent may set a new password,
// never an ordinary signed-in session (amr "password"). Supabase marks link sessions by how
// the link was verified: "recovery" normally, but "otp", "invite" or "email/signup" when the
// same click also confirms a pending invitation or signup. The session must also be fresh.
const EMAIL_LINK_METHODS = new Set(['recovery', 'otp', 'magiclink', 'invite', 'email/signup']);
const LINK_MAX_AGE_SECONDS = 60 * 60;

export function isRecoveryToken(token, nowSeconds = Math.floor(Date.now() / 1000)) {
  try {
    const payload = JSON.parse(Buffer.from(String(token).split('.')[1], 'base64url').toString('utf8'));
    const methods = Array.isArray(payload.amr) ? payload.amr.map((m) => (typeof m === 'string' ? m : m?.method)) : [];
    const fromEmailLink = methods.some((m) => EMAIL_LINK_METHODS.has(m));
    const fresh = Number.isFinite(payload.iat) && nowSeconds - payload.iat <= LINK_MAX_AGE_SECONDS;
    return fromEmailLink && fresh;
  } catch {
    return false;
  }
}

// appUrl: the dashboard's address; invite and reset links land on <appUrl>/reset-password.
// inviteByEmail: Supabase emails the invite itself (needs working email, see the README). Otherwise
// the link is returned to the administrator, who sends it on (WhatsApp, email, ...).
export function createSupabaseAuth({ url, anonKey, serviceRoleKey, store, appUrl = 'http://localhost:5173', inviteByEmail = false }) {
  const opts = { auth: { persistSession: false, autoRefreshToken: false } };
  const anon = createClient(url, anonKey, opts);
  const admin = createClient(url, serviceRoleKey, opts);

  const fail = (error) => {
    const e = new Error(error.message);
    e.status = 400;
    throw e;
  };
  const sessionOf = (s) => ({ access_token: s.access_token, refresh_token: s.refresh_token, expires_at: s.expires_at });

  return {
    kind: 'supabase',
    async login(email, password) {
      const { data, error } = await anon.auth.signInWithPassword({ email, password });
      if (error || !data?.session) return null;
      const user = await store.get('users', data.user.id);
      if (!user) return null; // authenticated but no profile row: treat as no access
      await store.update('users', user.id, { last_login_at: new Date().toISOString() });
      return { session: sessionOf(data.session), user };
    },
    async verify(token) {
      const { data, error } = await admin.auth.getUser(token);
      if (error || !data?.user) return null;
      return store.get('users', data.user.id);
    },
    async refresh(refreshToken) {
      const { data, error } = await anon.auth.refreshSession({ refresh_token: refreshToken });
      if (error || !data?.session) return null;
      const user = await store.get('users', data.user.id);
      return user ? { session: sessionOf(data.session), user } : null;
    },
    async logout(token) {
      await admin.auth.admin.signOut(token).catch(() => {});
    },
    // Supabase emails a one-time link that lands on <redirectTo> with a recovery session.
    async requestPasswordReset(email, redirectTo) {
      const { error } = await anon.auth.resetPasswordForEmail(email, { redirectTo });
      if (error) console.warn('[auth] password reset email not sent:', error.message);
    },
    // Only a token from that recovery link may set a new password, never an ordinary session.
    async resetPassword(token, password) {
      if (!isRecoveryToken(token)) return null;
      const { data, error } = await admin.auth.getUser(token);
      if (error || !data?.user) return null;
      const { error: upErr } = await admin.auth.admin.updateUserById(data.user.id, { password });
      if (upErr) {
        const e = new Error(upErr.message);
        e.status = 400;
        throw e;
      }
      await admin.auth.admin.signOut(token, 'global').catch(() => {}); // end every other session
      return store.get('users', data.user.id);
    },
    // Without a password the person is invited: they open the link and choose their own.
    // The profile row is written here, and only here (see migration 003): someone who signs up
    // with Supabase directly has no profile, so login() and verify() give them no access.
    async createUser({ name, email, password, role }) {
      const redirectTo = `${appUrl.replace(/\/+$/, '')}/reset-password`;
      let authUser; let inviteLink = null; let inviteSent = false;
      if (password) {
        const { data, error } = await admin.auth.admin.createUser({ email, password, email_confirm: true, user_metadata: { name } });
        if (error) fail(error);
        authUser = data.user;
      } else if (inviteByEmail) {
        const { data, error } = await admin.auth.admin.inviteUserByEmail(email, { data: { name }, redirectTo });
        if (error) fail(error);
        authUser = data.user; inviteSent = true;
      } else {
        const { data, error } = await admin.auth.admin.generateLink({ type: 'invite', email, options: { data: { name }, redirectTo } });
        if (error) fail(error);
        authUser = data.user; inviteLink = data.properties?.action_link ?? null;
      }
      const { data: row, error: upErr } = await admin.from('users')
        .upsert({ id: authUser.id, name, email, role }, { onConflict: 'id' })
        .select().single();
      if (upErr) throw upErr;
      return { user: row, ...(inviteLink ? { invite_link: inviteLink } : {}), ...(inviteSent ? { invite_sent: true } : {}) };
    },
    // A new link for someone who hasn't set a password yet: a recovery link lands on the same
    // page and lets them choose one.
    async inviteLink(user) {
      const redirectTo = `${appUrl.replace(/\/+$/, '')}/reset-password`;
      if (inviteByEmail) {
        const { error } = await anon.auth.resetPasswordForEmail(user.email, { redirectTo });
        if (error) fail(error);
        return { invite_sent: true };
      }
      const { data, error } = await admin.auth.admin.generateLink({ type: 'recovery', email: user.email, options: { redirectTo } });
      if (error) fail(error);
      return { invite_link: data.properties?.action_link ?? null };
    },
  };
}
