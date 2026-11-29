import { useState } from 'react';
import { api } from '../services/client.js';
import { useAsync } from '../lib/useAsync.js';
import { Loading, ErrorNote, Empty, PageHead, Pager, TableWrap } from '../components/ui.jsx';
import { dateTime } from '../lib/format.js';

const GROUPS = {
  '': 'All actions',
  'USER_LOGIN,USER_LOGIN_FAILED,USER_LOGIN_LOCKED,USER_LOGOUT,PASSWORD_RESET_REQUESTED,PASSWORD_RESET,PASSWORD_RESET_FAILED': 'Sign-ins and passwords',
  'IP_BLOCKED,IP_UNBLOCKED,IP_MARKED_SUSPICIOUS': 'Responses',
  'INCIDENT_CREATED,INCIDENT_STATUS_CHANGED,INCIDENT_VIEWED,EVIDENCE_VIEWED': 'Incidents',
  'USER_CREATED,USER_ROLE_CHANGED,RULE_MODIFIED': 'Administration',
  ACCESS_DENIED: 'Access denied',
  REPORT_GENERATED: 'Reports',
};
const LABEL = (a) => a.toLowerCase().replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase());

export default function Audit() {
  const [action, setAction] = useState('');
  const [result, setResult] = useState('');
  const [user, setUser] = useState('');
  const [page, setPage] = useState(1);
  const res = useAsync(() => api.audit({ action, result, user, page, limit: 30 }), [action, result, user, page]);

  return (
    <div>
      <PageHead eyebrow="Administration" title="Audit log" sub="Every security-relevant action, newest first. Entries can’t be edited or deleted." />
      <div className="filters">
        <label className="select"><span>Action</span><select value={action} onChange={(e) => { setAction(e.target.value); setPage(1); }}>{Object.entries(GROUPS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></label>
        <label className="select"><span>Result</span><select value={result} onChange={(e) => { setResult(e.target.value); setPage(1); }}><option value="">Any</option><option value="SUCCESS">Success</option><option value="FAILURE">Failure</option><option value="DENIED">Denied</option></select></label>
        <input type="search" placeholder="Filter by user" aria-label="Filter by user" onKeyDown={(e) => { if (e.key === 'Enter') { setUser(e.currentTarget.value.trim()); setPage(1); } }} />
      </div>
      <ErrorNote error={res.error} onRetry={res.reload} />
      {!res.data ? <Loading /> : res.data.items.length ? (
        <TableWrap><table className="table">
          <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Target</th><th>Result</th><th>Details</th></tr></thead>
          <tbody>{res.data.items.map((a) => (
            <tr key={a.id} className={a.result !== 'SUCCESS' ? 'row-flag' : ''}>
              <td className="when">{dateTime(a.at)}</td>
              <td className="when">{a.user_name}{a.role && <div className="small muted">{a.role.toLowerCase()}</div>}</td>
              <td>{LABEL(a.action)}</td>
              <td className="mono small">{a.target}</td>
              <td><span className={`pill pill-${a.result.toLowerCase()}`}>{a.result.toLowerCase()}</span></td>
              <td className="small muted details">{a.details ? Object.entries(a.details).filter(([, v]) => v != null).map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`).join('; ') : ''}</td>
            </tr>
          ))}</tbody>
        </table></TableWrap>
      ) : <Empty>No entries match these filters.</Empty>}
      {res.data && <Pager {...res.data} noun="entries" onPage={setPage} />}
    </div>
  );
}
