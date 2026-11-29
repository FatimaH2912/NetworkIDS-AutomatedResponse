import { useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../services/client.js';
import { useAsync } from '../lib/useAsync.js';
import { useDataChanged, notifyDataChanged } from '../lib/events.js';
import { useAuth } from '../lib/auth.jsx';
import { Loading, ErrorNote, Empty, PageHead, Ip, Field, TableWrap } from '../components/ui.jsx';
import { dateTime, timeAgo } from '../lib/format.js';

const BL_STATUS = { ACTIVE: 'Blocked', EXPIRED: 'Expired', REMOVED: 'Unblocked' };
const ORIGIN = { MANUAL: 'Manual', AUTOMATED: 'Automatic' };
const ACTION = { BLOCK_IP: 'Block IP', UNBLOCK_IP: 'Unblock IP', MARK_SUSPICIOUS: 'Mark suspicious', STATUS_UPDATE: 'Status update' };

export default function Response() {
  const { can } = useAuth();
  const [tab, setTab] = useState('current');
  const bl = useAsync(() => api.blocklist(), []);
  const log = useAsync(() => api.responses(), []);
  const watch = useAsync(() => api.watchlist(), []);
  const reload = () => { bl.reload(true); log.reload(true); watch.reload(true); notifyDataChanged(); };
  useDataChanged(bl.reload);
  useDataChanged(log.reload);

  const current = bl.data?.filter((b) => b.status === 'ACTIVE') || [];
  const history = bl.data?.filter((b) => b.status !== 'ACTIVE') || [];

  return (
    <div>
      <PageHead eyebrow="Containment" title="Response" sub="The temporary blocklist, suspicious sources and every response action taken." />
      {can('responses:perform') && <BlockForm onDone={reload} />}
      <div className="tabs" role="tablist">
        {[['current', `Blocked now (${current.length})`], ['history', 'Block history'], ['watch', `Suspicious sources (${watch.data?.length ?? 0})`], ['log', 'Action log']].map(([k, l]) => (
          <button key={k} role="tab" aria-selected={tab === k} className={tab === k ? 'on' : ''} onClick={() => setTab(k)}>{l}</button>
        ))}
      </div>
      <ErrorNote error={bl.error || log.error} onRetry={reload} />
      {tab === 'current' && (!bl.data ? <Loading /> : <BlockTable rows={current} canAct={can('responses:perform')} onDone={reload} empty="No addresses are blocked right now." />)}
      {tab === 'history' && (!bl.data ? <Loading /> : <BlockTable rows={history} empty="No past blocks." />)}
      {tab === 'watch' && (!watch.data ? <Loading /> : watch.data.length ? (
        <TableWrap><table className="table"><thead><tr><th>Source</th><th>Marked</th><th>By</th><th>Incident</th></tr></thead>
          <tbody>{watch.data.map((w) => <tr key={w.id}><td><Ip>{w.ip}</Ip></td><td className="when">{timeAgo(w.created_at)}</td><td>{w.created_by}</td><td>{w.incident_id ? <Link className="code-link" to={`/incidents/${w.incident_id}`}>Open</Link> : '—'}</td></tr>)}</tbody>
        </table></TableWrap>) : <Empty>No sources are marked suspicious.</Empty>)}
      {tab === 'log' && (!log.data ? <Loading /> : log.data.length ? (
        <TableWrap><table className="table">
          <thead><tr><th>Time</th><th>Action</th><th>Target</th><th>How</th><th>By</th><th>Result</th><th>Incident</th></tr></thead>
          <tbody>{log.data.map((r) => (
            <tr key={r.id}><td className="when" title={dateTime(r.created_at)}>{timeAgo(r.created_at)}</td><td>{ACTION[r.action]}</td><td><Ip>{r.target}</Ip></td><td>{ORIGIN[r.origin]}</td><td>{r.performed_by_name}</td>
              <td><span className={`pill pill-${r.status.toLowerCase()}`}>{r.status.toLowerCase()}</span></td>
              <td>{r.incident_code ? <Link className="code-link" to={`/incidents/${r.incident_id}`}>{r.incident_code}</Link> : '—'}</td></tr>
          ))}</tbody>
        </table></TableWrap>) : <Empty>No response actions yet.</Empty>)}
    </div>
  );
}

function BlockTable({ rows, canAct, onDone, empty }) {
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);
  if (!rows.length) return <Empty>{empty}</Empty>;
  return (
    <>
      {error && <div className="note note-error" role="alert">{error}</div>}
      <TableWrap><table className="table">
        <thead><tr><th>Address</th><th>State</th><th>How</th><th>Reason</th><th>Since</th><th>Until</th><th>Incident</th>{canAct && <th><span className="sr-only">Actions</span></th>}</tr></thead>
        <tbody>{rows.map((b) => (
          <tr key={b.id}>
            <td><Ip>{b.ip}</Ip></td>
            <td><span className={`pill pill-bl-${b.status.toLowerCase()}`}>{BL_STATUS[b.status]}</span></td>
            <td>{ORIGIN[b.origin] ?? b.origin}</td>
            <td className="small">{b.reason || '—'}</td>
            <td className="when" title={dateTime(b.created_at)}>{timeAgo(b.created_at)}</td>
            <td className="when">{b.status === 'REMOVED' ? `removed by ${b.removed_by}` : dateTime(b.expires_at)}</td>
            <td>{b.incident_code ? <Link className="code-link" to={`/incidents/${b.incident_id}`}>{b.incident_code}</Link> : '—'}</td>
            {canAct && <td>{b.status === 'ACTIVE' && (
              <button className="btn btn-quiet" disabled={busy === b.id} onClick={async () => {
                setBusy(b.id); setError(null);
                try { await api.unblock(b.id); onDone(); } catch (e) { setError(e.message); } finally { setBusy(null); }
              }}>{busy === b.id ? 'Unblocking…' : 'Unblock'}</button>)}</td>}
          </tr>
        ))}</tbody>
      </table></TableWrap>
    </>
  );
}

function BlockForm({ onDone }) {
  const [ip, setIp] = useState('');
  const [minutes, setMinutes] = useState(60);
  const [reason, setReason] = useState('');
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  async function submit(e) {
    e.preventDefault();
    setBusy(true); setMsg(null);
    try {
      const r = await api.block({ ip: ip.trim(), duration_minutes: Number(minutes), reason: reason || undefined });
      setMsg({ ok: true, text: `${r.ip} blocked until ${dateTime(r.expires_at)}.` });
      setIp(''); setReason('');
      onDone();
    } catch (err) {
      setMsg({ ok: false, text: err.errors ? err.errors.map((x) => `${x.field}: ${x.message}`).join('; ') : err.message });
    } finally { setBusy(false); }
  }
  return (
    <form className="panel block-form" onSubmit={submit}>
      <header className="panel-head"><h2>Block an address</h2><span className="muted">Controlled test network only (192.168.56.0/24). Recorded in the audit log.</span></header>
      <div className="form-row">
        <Field label="IPv4 address"><input required value={ip} onChange={(e) => setIp(e.target.value)} placeholder="192.168.56.120" inputMode="decimal" pattern="^(\d{1,3}\.){3}\d{1,3}$" /></Field>
        <Field label="Duration"><select value={minutes} onChange={(e) => setMinutes(e.target.value)}>{[[15, '15 minutes'], [60, '1 hour'], [240, '4 hours'], [1440, '24 hours']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></Field>
        <Field label="Reason"><input value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} placeholder="Why you are blocking it" /></Field>
        <button className="btn btn-danger" disabled={busy}>{busy ? 'Blocking…' : 'Block address'}</button>
      </div>
      {msg && <div className={`note ${msg.ok ? 'note-ok' : 'note-error'}`} role={msg.ok ? 'status' : 'alert'}>{msg.text}</div>}
    </form>
  );
}
