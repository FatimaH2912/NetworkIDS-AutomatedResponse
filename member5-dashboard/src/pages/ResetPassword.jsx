import { useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { AnimatePresence, motion } from 'motion/react';
import { api } from '../services/client.js';
import AuthScene, { GlassHead, GlassTitle, PasswordField, swap, shake } from '../components/AuthScene.jsx';

// The emailed link lands here as /reset-password#access_token=…&type=recovery
// (or #error_description=… when the link has expired). The token is read once and
// wiped from the address bar so it doesn't linger in history or get copied along.
function readLink() {
  const hash = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  const token = hash.get('access_token');
  const linkError = hash.get('error_description') || hash.get('error');
  // Invite links (type=invite) land here too: the person is choosing their first password.
  const invite = hash.get('type') === 'invite';
  if (window.location.hash) window.history.replaceState(null, '', window.location.pathname);
  return { token, linkError, invite };
}

const MIN = 10;

export default function ResetPassword() {
  const [{ token, linkError, invite }] = useState(readLink);
  const [view, setView] = useState(token ? 'form' : 'invalid'); // form | done | invalid
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [reveal, setReveal] = useState(false);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const body = useRef(null);

  const longEnough = password.length >= MIN;

  async function submit(e) {
    e.preventDefault();
    if (!longEnough) { setError(`Use at least ${MIN} characters.`); shake(body.current); return; }
    if (password !== confirm) { setError('The two passwords don’t match.'); shake(body.current); return; }
    setBusy(true); setError(null);
    try {
      await api.resetPassword(token, password);
      setView('done');
    } catch (err) {
      if (err.status === 400 && /link/i.test(err.message)) setView('invalid');
      else { setError(err.message); shake(body.current); }
    } finally { setBusy(false); }
  }

  return (
    <AuthScene bodyRef={body} labelledBy="reset-title">
      <AnimatePresence mode="wait" initial={false}>
        {view === 'form' && (
          <motion.div key="form" {...swap}>
            <GlassHead id="reset-title" title={invite ? 'Welcome' : 'New password'}
              sub={invite ? 'Choose a password to finish setting up your account.' : 'You’ll be signed out everywhere else once it’s saved.'} />
            <form onSubmit={submit} className="glass-form" noValidate>
              <PasswordField label="New password" value={password} onChange={setPassword} reveal={reveal} onReveal={() => setReveal((v) => !v)}
                autoComplete="new-password" invalid={!!error} describedBy="pw-rule" autoFocus />
              <PasswordField label="Confirm new password" value={confirm} onChange={setConfirm} reveal={reveal} onReveal={() => setReveal((v) => !v)}
                autoComplete="new-password" invalid={!!error && password !== confirm} />
              <p id="pw-rule" className={`pw-rule ${longEnough ? 'is-met' : ''}`}>
                <i aria-hidden="true" />At least {MIN} characters
              </p>
              {error && <p className="gfield-error" role="alert">{error}</p>}
              <button className={`glass-go ${busy ? 'is-busy' : ''}`} disabled={busy}>
                <span>{busy ? 'Saving' : 'Save password'}</span>
              </button>
            </form>
          </motion.div>
        )}

        {view === 'done' && (
          <motion.div key="done" {...swap}>
            <div className="glass-head">
              <span className="glass-mark glass-mark-ok" aria-hidden="true">
                <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path className="tick" d="m5 12.5 4.5 4.5L19 7.5" /></svg>
              </span>
              <GlassTitle id="reset-title" text={invite ? 'You’re all set' : 'Password updated'} />
              <p className="glass-sub">{invite ? 'Sign in with your email and the password you just chose.' : 'Sign in with your new password.'}</p>
            </div>
            <Link className="glass-go" to="/login" replace><span>Sign in</span></Link>
          </motion.div>
        )}

        {view === 'invalid' && (
          <motion.div key="invalid" {...swap}>
            <GlassHead id="reset-title" title="Link expired" animateIn={false}
              sub={linkError && !/expired|invalid/i.test(linkError) ? linkError : invite
                ? 'This invite link is invalid, already used or has expired. Ask an administrator for a new one.'
                : 'This reset link is invalid, already used or has expired. Request a new one and use the latest email.'} />
            <Link className="glass-go" to="/login" replace state={{ view: 'forgot' }}><span>Request a new link</span></Link>
            <Link className="glass-back" to="/login" replace>Back to sign in</Link>
          </motion.div>
        )}
      </AnimatePresence>
    </AuthScene>
  );
}
