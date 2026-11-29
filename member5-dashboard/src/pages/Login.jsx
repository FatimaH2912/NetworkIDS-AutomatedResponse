import { useRef, useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'motion/react';
import { useAuth } from '../lib/auth.jsx';
import { api, DATA_MODE } from '../services/client.js';
import { DEMO_USERS, DEMO_PASSWORD } from '../mock-api/demo.js';
import { ROLE_LABELS } from '@shared/constants.js';
import AuthScene, { GlassHead, GlassTitle, PasswordField, rise, swap, isCalm, shake } from '../components/AuthScene.jsx';

const ROLE_SHORT = { ADMIN: 'Admin', ANALYST: 'Analyst', VIEWER: 'Viewer' };
const ROLE_HINT = {
  ADMIN: 'Everything, including blocking IPs, users and the audit log.',
  ANALYST: 'Investigate incidents, view evidence and write reports.',
  VIEWER: 'The dashboard and general statistics only.',
};
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export default function Login() {
  const { user, login, expired } = useAuth();
  const nav = useNavigate();
  const loc = useLocation();
  const [view, setView] = useState(loc.state?.view === 'forgot' ? 'forgot' : 'signin'); // signin | forgot | sent
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [reveal, setReveal] = useState(false);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(null); // null | 'form' | 'reset' | role email
  const [leaving, setLeaving] = useState(false);
  const [hint, setHint] = useState(null);
  const [demoSent, setDemoSent] = useState(false);
  const warp = useRef(0);
  const body = useRef(null);
  const first = useRef(true); // the staggered entrance plays once, not on every view swap

  if (user && !leaving) return <Navigate to={loc.state?.from || '/'} replace />;

  function go(next) {
    first.current = false;
    setError(null);
    setView(next);
  }

  // On success the card folds into the wormhole, the camera warps, then the console opens.
  async function submit(e, creds) {
    e?.preventDefault();
    setBusy(creds?.email ?? 'form'); setError(null); setLeaving(true);
    try {
      await login(creds?.email ?? email, creds?.password ?? password);
      warp.current = 1;
      try { sessionStorage.setItem('ids.arrive', '1'); } catch { /* private mode */ }
      await new Promise((r) => setTimeout(r, isCalm() ? 0 : 1500));
      nav(loc.state?.from || '/', { replace: true });
    } catch (err) {
      setError(err.message); setLeaving(false); warp.current = 0; shake(body.current);
    } finally { setBusy(null); }
  }

  async function requestReset(e) {
    e.preventDefault();
    const addr = email.trim();
    if (!EMAIL_RE.test(addr)) { setError('Enter the email address you sign in with.'); shake(body.current); return; }
    setBusy('reset'); setError(null);
    try {
      const res = await api.forgotPassword(addr);
      setDemoSent(Boolean(res?.demo));
      go('sent');
    } catch (err) {
      setError(err.message); shake(body.current);
    } finally { setBusy(null); }
  }

  const demoAccounts = DEMO_USERS.filter((u) => u.email !== 'sara@ids.lab');
  const enter = first.current ? 'hidden' : false;

  return (
    <AuthScene warp={warp} leaving={Boolean(leaving && user)} bodyRef={body} labelledBy="login-title"
      foot="Wireshark capture, risk scoring, automated response">
      <AnimatePresence mode="wait" initial={false}>
        {view === 'signin' && (
          <motion.div key="signin" {...swap}>
            <GlassHead id="login-title" title="Sign in" sub="Every attack on the network, traced to its source." animateIn={first.current} />
            {expired && <div className="note">Your session ended. Sign in again to continue.</div>}

            <form onSubmit={submit} className="glass-form">
              <motion.label className="gfield" variants={rise} initial={enter} animate="show" custom={1}>
                <input type="email" autoComplete="username" required placeholder=" " value={email}
                  onChange={(e) => setEmail(e.target.value)} aria-invalid={!!error || undefined} aria-describedby={error ? 'login-error' : undefined} />
                <span>Email</span>
              </motion.label>
              <motion.div variants={rise} initial={enter} animate="show" custom={2}>
                <PasswordField label="Password" value={password} onChange={setPassword} reveal={reveal} onReveal={() => setReveal((v) => !v)}
                  autoComplete="current-password" invalid={!!error} describedBy={error ? 'login-error' : undefined} />
              </motion.div>
              <motion.div className="glass-row" variants={rise} initial={enter} animate="show" custom={2}>
                {error ? <p id="login-error" className="gfield-error" role="alert">{error}</p> : <span />}
                <button type="button" className="glass-link" onClick={() => go('forgot')}>Forgot password?</button>
              </motion.div>
              <motion.button className={`glass-go ${busy === 'form' ? 'is-busy' : ''}`} disabled={!!busy}
                variants={rise} initial={enter} animate="show" custom={3}>
                <span>{busy === 'form' ? 'Signing in' : 'Sign in'}</span>
              </motion.button>
            </form>

            {DATA_MODE === 'demo' && (
              <motion.div className="glass-roles" variants={rise} initial={enter} animate="show" custom={4}>
                <p className="glass-or"><span>or explore as a role</span></p>
                <div className="role-row" onPointerLeave={() => setHint(null)}>
                  {demoAccounts.map((u) => (
                    <button key={u.email} type="button" className={`role-chip ${busy === u.email ? 'is-busy' : ''}`}
                      disabled={!!busy}
                      onPointerEnter={() => setHint(u.role)} onFocus={() => setHint(u.role)} onBlur={() => setHint(null)}
                      onClick={() => submit(null, { email: u.email, password: DEMO_PASSWORD })}>
                      {ROLE_SHORT[u.role]}
                    </button>
                  ))}
                </div>
                <p className="role-hint" aria-live="polite">
                  {hint ? <><b>{ROLE_LABELS[hint]}</b>: {ROLE_HINT[hint]}</> : 'Runs on demo data. Pick a role to see what it can do.'}
                </p>
              </motion.div>
            )}
          </motion.div>
        )}

        {view === 'forgot' && (
          <motion.div key="forgot" {...swap}>
            <GlassHead id="login-title" title="Reset password" sub="Enter the email you sign in with and we’ll send you a link to choose a new password." animateIn={false} />
            <form onSubmit={requestReset} className="glass-form" noValidate>
              <label className="gfield">
                <input type="email" autoComplete="username" required placeholder=" " value={email} autoFocus
                  onChange={(e) => setEmail(e.target.value)} aria-invalid={!!error || undefined} aria-describedby={error ? 'forgot-error' : undefined} />
                <span>Email</span>
              </label>
              {error && <p id="forgot-error" className="gfield-error" role="alert">{error}</p>}
              <button className={`glass-go ${busy === 'reset' ? 'is-busy' : ''}`} disabled={!!busy}>
                <span>{busy === 'reset' ? 'Sending link' : 'Send reset link'}</span>
              </button>
            </form>
            <button type="button" className="glass-back" onClick={() => go('signin')}>Back to sign in</button>
          </motion.div>
        )}

        {view === 'sent' && (
          <motion.div key="sent" {...swap}>
            <div className="glass-head">
              <span className="glass-mark glass-mark-sent" aria-hidden="true">
                <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
                  <rect x="3" y="5" width="18" height="14" rx="3" /><path className="env-flap" d="m4 7 8 6 8-6" />
                </svg>
              </span>
              <GlassTitle id="login-title" text="Check your email" />
              <p className="glass-sub">If <b className="glass-email">{email.trim()}</b> has an account, a link to reset the password is on its way. It works once and expires after an hour.</p>
            </div>
            {demoSent && (
              <p className="glass-note">This demo runs without a mail server, so no email is sent. Pick a role on the sign-in screen to look around.</p>
            )}
            <button type="button" className="glass-go" onClick={() => go('signin')}><span>Back to sign in</span></button>
            <button type="button" className="glass-back" onClick={() => go('forgot')}>Use a different email</button>
          </motion.div>
        )}
      </AnimatePresence>
    </AuthScene>
  );
}
