import { useState } from 'react';
import { api } from '../services/client.js';
import { useAsync } from '../lib/useAsync.js';
import { useAuth } from '../lib/auth.jsx';
import { Loading, ErrorNote, PageHead, Attack } from '../components/ui.jsx';
import { timeAgo } from '../lib/format.js';

const UNIT = { NET_PORT_SCAN: 'distinct ports', NET_BRUTE_FORCE: 'attempts', NET_HIGH_VOLUME: 'packets per second', NET_REPEATED_CONN: 'connections' };

export default function Rules() {
  const { can } = useAuth();
  const res = useAsync(() => api.rules(), []);
  return (
    <div>
      <PageHead eyebrow="Administration" title="Detection rules" sub="Thresholds for the detection rules. The detection engine reads these values, so changes apply on its next refresh." />
      <ErrorNote error={res.error} onRetry={res.reload} />
      {!res.data ? <Loading /> : (
        <div className="rules">
          {res.data.map((r) => <Rule key={r.id} rule={r} editable={can('rules:configure')} onSaved={() => res.reload(true)} />)}
        </div>
      )}
    </div>
  );
}

function Rule({ rule, editable, onSaved }) {
  const [threshold, setThreshold] = useState(rule.threshold);
  const [windowS, setWindowS] = useState(rule.window_seconds);
  const [enabled, setEnabled] = useState(rule.enabled);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const dirty = threshold !== rule.threshold || windowS !== rule.window_seconds || enabled !== rule.enabled;

  async function save() {
    setBusy(true); setMsg(null);
    try {
      const body = {};
      if (threshold !== rule.threshold) body.threshold = threshold;
      if (windowS !== rule.window_seconds) body.window_seconds = windowS;
      if (enabled !== rule.enabled) body.enabled = enabled;
      await api.updateRule(rule.id, body);
      setMsg({ ok: true, text: 'Saved. The change is in the audit log.' });
      onSaved();
    } catch (e) {
      setMsg({ ok: false, text: e.errors ? e.errors.map((x) => `${x.field}: ${x.message}`).join('; ') : e.message });
    } finally { setBusy(false); }
  }

  return (
    <section className={`panel rule ${enabled ? '' : 'rule-off'}`}>
      <header className="panel-head">
        <h2>{rule.name}</h2><Attack type={rule.attack_type} /><span className="mono muted">{rule.key}</span>
      </header>
      <p>{rule.description}</p>
      <p className="sentence">
        Raise an alert when one source exceeds{' '}
        {editable ? <input type="number" min="1" value={threshold} onChange={(e) => setThreshold(parseInt(e.target.value, 10) || 0)} aria-label="Threshold" /> : <b>{rule.threshold}</b>}
        {' '}{UNIT[rule.key] || 'events'} within{' '}
        {editable ? <input type="number" min="1" value={windowS} onChange={(e) => setWindowS(parseInt(e.target.value, 10) || 0)} aria-label="Time window in seconds" /> : <b>{rule.window_seconds}</b>}
        {' '}seconds.
      </p>
      <p className="muted small">Last changed {timeAgo(rule.updated_at)} by {rule.updated_by}.</p>
      {editable && (
        <div className="actions-row">
          <label className="check"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Rule enabled</label>
          <button className="btn btn-primary" disabled={!dirty || busy} onClick={save}>{busy ? 'Saving…' : 'Save rule'}</button>
          {dirty && <button className="btn btn-quiet" onClick={() => { setThreshold(rule.threshold); setWindowS(rule.window_seconds); setEnabled(rule.enabled); }}>Discard changes</button>}
        </div>
      )}
      {msg && <div className={`note ${msg.ok ? 'note-ok' : 'note-error'}`} role="status">{msg.text}</div>}
    </section>
  );
}
