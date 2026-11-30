import { useState } from 'react';
import { api } from '../services/client.js';
import { useAsync } from '../lib/useAsync.js';
import { useAuth } from '../lib/auth.jsx';
import { Loading, ErrorNote, PageHead, Field, TableWrap } from '../components/ui.jsx';
import { timeAgo, dateOnly } from '../lib/format.js';
import { ROLES, ROLE_LABELS } from '@shared/constants.js';
import { PERMISSIONS } from '@shared/rbac.js';

const PERM_LABELS = {
  'dashboard:view': 'View the dashboard', 'stats:view': 'View security statistics', 'incidents:view': 'View incidents (viewers: limited fields)',
  'incidents:view_full': 'See addresses and detection details', 'incidents:update': 'Investigate and update incident status', 'evidence:view': 'View evidence',
  'reports:generate': 'Generate reports', 'responses:view': 'View blocklist and responses',
  'responses:perform': 'Block and unblock IPs', 'rules:view': 'View detection rules', 'rules:configure': 'Change detection rules',
  'users:manage': 'Manage users and roles', 'audit:view': 'View the audit log',
};

export default function Users() {
  const { user: me } = useAuth();
  const res = useAsync(() => api.users(), []);
  const [msg, setMsg] = useState(null);

  async function changeRole(u, role) {
    setMsg(null);
    try {
      await api.setRole(u.id, role);
      setMsg({ ok: true, text: `${u.name} is now ${ROLE_LABELS[role]}.` });
      res.reload(true);
    } catch (e) { setMsg({ ok: false, text: e.message }); }
  }

  return (
    <div>
      <PageHead eyebrow="Administration" title="Users and roles" sub="Role changes take effect on the user’s next request and are recorded in the audit log." />
      <ErrorNote error={res.error} onRetry={res.reload} />
      {msg && <div className={`note ${msg.ok ? 'note-ok' : 'note-error'}`} role="status">{msg.text}</div>}
      {!res.data ? <Loading /> : (
        <TableWrap><table className="table">
          <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Last sign-in</th><th>Created</th></tr></thead>
          <tbody>{res.data.map((u) => (
            <tr key={u.id}>
              <td>{u.name}{String(u.id) === String(me.id) && <span className="muted you">(you)</span>}</td>
              <td>{u.email}</td>
              <td>{String(u.id) === String(me.id) ? ROLE_LABELS[u.role] : (
                <select value={u.role} onChange={(e) => changeRole(u, e.target.value)} aria-label={`Role for ${u.name}`}>
                  {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABELS[r]}</option>)}
                </select>)}</td>
              <td className="when">{u.last_login_at ? timeAgo(u.last_login_at) : 'Never'}</td>
              <td className="when">{dateOnly(u.created_at)}</td>
            </tr>
          ))}</tbody>
        </table></TableWrap>
      )}
      <NewUser onDone={() => res.reload(true)} />
      <section className="panel">
        <header className="panel-head"><h2>What each role can do</h2></header>
        <TableWrap stack={false}><table className="table table-tight matrix">
          <thead><tr><th>Permission</th>{ROLES.map((r) => <th key={r}>{ROLE_LABELS[r]}</th>)}</tr></thead>
          <tbody>{Object.entries(PERMISSIONS).map(([p, roles]) => (
            <tr key={p}><td>{PERM_LABELS[p] || p}</td>{ROLES.map((r) => <td key={r} aria-label={roles.includes(r) ? 'Allowed' : 'Not allowed'}>{roles.includes(r) ? '✓' : ''}</td>)}</tr>
          ))}</tbody>
        </table></TableWrap>
      </section>
    </div>
  );
}

function NewUser({ onDone }) {
  const empty = { name: '', email: '', role: 'VIEWER', password: '' };
  const [f, setF] = useState(empty);
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setF({ ...f, [k]: e.target.value });
  async function submit(e) {
    e.preventDefault();
    setBusy(true); setMsg(null);
    try {
      const u = await api.createUser(f);
      setMsg({ ok: true, text: `${u.name} can now sign in as ${ROLE_LABELS[u.role]}.` });
      setF(empty); onDone();
    } catch (err) {
      setMsg({ ok: false, text: err.errors ? err.errors.map((x) => `${x.field}: ${x.message}`).join('; ') : err.message });
    } finally { setBusy(false); }
  }
  return (
    <form className="panel" onSubmit={submit}>
      <header className="panel-head"><h2>Add a user</h2></header>
      <div className="form-row">
        <Field label="Name"><input required maxLength={100} value={f.name} onChange={set('name')} /></Field>
        <Field label="Email"><input required type="email" value={f.email} onChange={set('email')} /></Field>
        <Field label="Role"><select value={f.role} onChange={set('role')}>{ROLES.map((r) => <option key={r} value={r}>{ROLE_LABELS[r]}</option>)}</select></Field>
        <Field label="Temporary password" hint="At least 10 characters"><input required type="password" minLength={10} autoComplete="new-password" value={f.password} onChange={set('password')} /></Field>
        <button className="btn btn-primary" disabled={busy}>{busy ? 'Adding…' : 'Add user'}</button>
      </div>
      {msg && <div className={`note ${msg.ok ? 'note-ok' : 'note-error'}`} role="status">{msg.text}</div>}
    </form>
  );
}
