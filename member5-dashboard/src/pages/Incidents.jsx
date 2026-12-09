import { useCallback, useEffect } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api } from '../services/client.js';
import { useAsync } from '../lib/useAsync.js';
import { useDataChanged } from '../lib/events.js';
import { useAuth } from '../lib/auth.jsx';
import { Severity, Status, Attack, Ip, RiskRuler, SourceTags, Loading, ErrorNote, Empty, Pager, PageHead, TableWrap } from '../components/ui.jsx';
import { dateTime, timeAgo } from '../lib/format.js';
import { ATTACK_LABELS, STATUS_LABELS } from '@shared/constants.js';

const DETECTED_BY = { NETWORK: 'Network sensor only', WAZUH: 'Wazuh only', HYBRID: 'Both (correlated)' };

const SEVS = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' };

export default function Incidents() {
  const { can } = useAuth();
  const full = can('incidents:view_full');
  const [params, setParams] = useSearchParams();
  const q = Object.fromEntries(params);
  const key = params.toString();
  const res = useAsync(() => api.incidents({ limit: 20, ...q }), [key]);
  useDataChanged(useCallback(res.reload, [res.reload]));
  // Refresh incidents while this page is open so pipeline detections appear automatically.
  useEffect(() => {
    const timer = window.setInterval(() => res.reload(true), 5000);
    return () => window.clearInterval(timer);
  }, [res.reload]);

  const set = (k, v) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v); else next.delete(k);
    if (k !== 'page') next.delete('page');
    setParams(next, { replace: true });
  };

  return (
    <div>
      <PageHead title="Incidents" eyebrow="Detections" sub={full ? 'Every detection the pipeline turned into an incident.' : 'You can see attack type, severity and status. Addresses and evidence are limited to analysts.'} />
      <div className="filters" role="search">
        {full && <input type="search" placeholder="Search IP, code or rule" defaultValue={q.search || ''} onKeyDown={(e) => { if (e.key === 'Enter') set('search', e.currentTarget.value.trim()); }} aria-label="Search incidents" />}
        <Select label="Status" value={q.status} onChange={(v) => set('status', v)} options={STATUS_LABELS} />
        <Select label="Severity" value={q.severity} onChange={(v) => set('severity', v)} options={SEVS} />
        <Select label="Attack" value={q.attack_type} onChange={(v) => set('attack_type', v)} options={ATTACK_LABELS} />
        <Select label="Detected by" value={q.detection} onChange={(v) => set('detection', v)} options={DETECTED_BY} />
        <Select label="Sort" value={q.sort} onChange={(v) => set('sort', v)} options={{ risk_score: 'Highest risk' }} placeholder="Newest first" />
        {key && <button className="btn btn-quiet" onClick={() => setParams({}, { replace: true })}>Clear filters</button>}
      </div>

      <ErrorNote error={res.error} onRetry={res.reload} />
      {res.loading && !res.data ? <Loading /> : res.data?.items.length ? (
        <TableWrap>
          <table className="table">
            <thead><tr><th>Incident</th><th>Attack</th><th>Risk</th><th>Detected by</th>{full && <th>Source</th>}{full && <th>Target</th>}{full && <th>Rule</th>}<th>Status</th><th className="when">Detected</th></tr></thead>
            <tbody>
              {res.data.items.map((i) => (
                <tr key={i.id}>
                  <td><Link className="code-link" to={`/incidents/${i.id}`}>{i.code}</Link><Severity level={i.severity} /></td>
                  <td><Attack type={i.attack_type} /></td>
                  <td><RiskRuler score={i.risk_score} /></td>
                  <td><SourceTags sources={i.sources} /></td>
                  {full && <td><Ip>{i.source_ip}</Ip></td>}
                  {full && <td><Ip>{i.destination_ip}</Ip>{i.destination_port != null && <span className="mono muted">:{i.destination_port}</span>}</td>}
                  {full && <td><span className="mono">{i.detection_rule}</span></td>}
                  <td><Status status={i.status} /></td>
                  <td className="when" title={dateTime(i.detected_at)}>{timeAgo(i.detected_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableWrap>
      ) : <Empty>No incidents match these filters.</Empty>}
      {res.data && <Pager {...res.data} noun="incidents" onPage={(p) => set('page', String(p))} />}
    </div>
  );
}

function Select({ label, value, onChange, options, placeholder = 'Any' }) {
  return (
    <label className="select">
      <span>{label}</span>
      <select value={value || ''} onChange={(e) => onChange(e.target.value)}>
        <option value="">{placeholder}</option>
        {Object.entries(options).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
      </select>
    </label>
  );
}
