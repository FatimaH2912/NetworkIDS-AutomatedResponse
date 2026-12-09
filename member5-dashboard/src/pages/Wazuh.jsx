import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../services/client.js';
import { useAsync } from '../lib/useAsync.js';
import { useDataChanged } from '../lib/events.js';
import { Loading, ErrorNote, Empty, PageHead, Ip, TableWrap, Reveal, CountUp, Pager, WazuhLevel } from '../components/ui.jsx';
import Breakdown from '../charts/Breakdown.jsx';
import { sevColors } from '../theme.js';
import { dateTime, timeAgo } from '../lib/format.js';

// Member 2 runs Wazuh on the test hosts. This page shows its side of the hybrid system:
// which agents are reporting, the alerts they raise, and the Active Responses that carried
// out blocks on the attacked hosts.

const AGENT_STATUS = { ACTIVE: ['Active', 'success'], DISCONNECTED: ['Disconnected', 'failed'], NEVER_CONNECTED: ['Never connected', 'pending'] };
const AR_STATUS = { EXECUTED: ['Executed', 'applied'], FAILED: ['Failed', 'failed'], PENDING: ['Pending', 'pending'] };
const LEVELS = { low: 'Low (0–6)', medium: 'Medium (7–9)', high: 'High (10–11)', critical: 'Critical (12–15)' };
const LEVEL_COLORS = { low: sevColors.LOW, medium: sevColors.MEDIUM, high: sevColors.HIGH, critical: sevColors.CRITICAL };
const MIN_LEVELS = { 7: 'Level 7 and up', 10: 'Level 10 and up', 12: 'Level 12 and up' };

const duration = (sec) => (sec >= 3600 ? `${Math.round(sec / 3600)} h` : `${Math.round(sec / 60)} min`);

export default function Wazuh() {
  const [tab, setTab] = useState('alerts');
  const res = useAsync(() => api.wazuhOverview(), []);
  useDataChanged(useCallback(res.reload, [res.reload]));
  // Poll live Wazuh overview data while this page is open.
  useEffect(() => {
    const timer = window.setInterval(() => res.reload(true), 5000);
    return () => window.clearInterval(timer);
  }, [res.reload]);
  const d = res.data;

  return (
    <div>
      <PageHead eyebrow="Host detection" title="Wazuh"
        sub="Agents on the test hosts, the alerts they raise, and the Active Responses that carry out blocks." />
      <ErrorNote error={res.error} onRetry={res.reload} />
      {res.loading && !d ? <Loading /> : d && (
        <>
          <Reveal className="panel">
            <header className="panel-head"><h2>At a glance</h2></header>
            <div className="outcomes">
              <div><b>{d.summary.agents_active}/{d.summary.agents_total}</b><span>agents reporting</span></div>
              <div><b><CountUp value={d.summary.alerts_24h} /></b><span>alerts, last 24 hours</span></div>
              <div><b><CountUp value={d.summary.high_24h} /></b><span>at level 10 or higher</span></div>
              <div><b><CountUp value={d.summary.open_incidents_correlated} /></b><span>open incidents also seen by the network sensor</span></div>
              <div><b><CountUp value={d.summary.active_responses_7d} /></b><span>active responses, last 7 days</span></div>
            </div>
          </Reveal>

          <div className="split">
            <Reveal className="panel">
              <header className="panel-head"><h2>Agents</h2><span className="muted">One per test host</span></header>
              <TableWrap>
                <table className="table table-tight">
                  <thead><tr><th>ID</th><th>Host</th><th>Address</th><th>System</th><th>State</th><th>Last seen</th><th>Alerts (24 h)</th></tr></thead>
                  <tbody>{d.agents.map((a) => {
                    const [label, tone] = AGENT_STATUS[a.status] || [a.status, 'pending'];
                    return (
                      <tr key={a.agent_id}>
                        <td className="mono">{a.agent_id}</td>
                        <td>{a.name}</td>
                        <td><Ip>{a.ip}</Ip></td>
                        <td className="small">{a.os}</td>
                        <td><span className={`pill pill-${tone}`}>{label.toLowerCase()}</span></td>
                        <td className="when" title={dateTime(a.last_keepalive)}>{timeAgo(a.last_keepalive)}</td>
                        <td>{a.alerts_24h}</td>
                      </tr>
                    );
                  })}</tbody>
                </table>
              </TableWrap>
            </Reveal>
            <Breakdown title="Alert levels" note="Last 24 hours" data={d.by_level} labels={LEVELS} colors={LEVEL_COLORS} order={['critical', 'high', 'medium', 'low']}
              foot="Wazuh rates every rule from 0 to 15. Level 10 and up usually means an attack in progress." />
          </div>

          <div className="tabs" role="tablist">
            {[['alerts', 'Alerts'], ['rules', 'Top rules'], ['ar', `Active responses (${d.active_responses.length})`]].map(([k, l]) => (
              <button key={k} role="tab" aria-selected={tab === k} className={tab === k ? 'on' : ''} onClick={() => setTab(k)}>{l}</button>
            ))}
          </div>
          {tab === 'alerts' && <AlertFeed agents={d.agents} />}
          {tab === 'rules' && (d.top_rules.length ? (
            <TableWrap><table className="table">
              <thead><tr><th>Rule</th><th>Description</th><th>Level</th><th>Alerts (7 days)</th><th>Incidents</th></tr></thead>
              <tbody>{d.top_rules.map((r) => (
                <tr key={r.rule_id}><td className="mono">{r.rule_id}</td><td>{r.rule_name}</td><td><WazuhLevel level={r.level} /></td><td>{r.count}</td><td>{r.incidents || '—'}</td></tr>
              ))}</tbody>
            </table></TableWrap>
          ) : <Empty>No Wazuh alerts in the last 7 days.</Empty>)}
          {tab === 'ar' && (d.active_responses.length ? (
            <TableWrap><table className="table">
              <thead><tr><th>Time</th><th>Command</th><th>Agent</th><th>Blocked source</th><th>For</th><th>Result</th><th>Incident</th></tr></thead>
              <tbody>{d.active_responses.map((x) => {
                const [label, tone] = AR_STATUS[x.status] || [x.status, 'pending'];
                return (
                  <tr key={x.id}>
                    <td className="when" title={dateTime(x.at)}>{timeAgo(x.at)}</td>
                    <td><div><span className="mono">{x.command}</span>{x.message && <div className="mono muted small">{x.message}</div>}</div></td>
                    <td>{x.agent_name} <span className="mono muted">{x.agent_id}</span></td>
                    <td><Ip>{x.srcip}</Ip></td>
                    <td>{duration(x.timeout_sec)}</td>
                    <td><span className={`pill pill-${tone}`}>{label.toLowerCase()}</span></td>
                    <td>{x.incident_code ? <Link className="code-link" to={`/incidents/${x.incident_id}`}>{x.incident_code}</Link> : '—'}</td>
                  </tr>
                );
              })}</tbody>
            </table></TableWrap>
          ) : <Empty>No active responses yet. They run when an incident is blocked automatically.</Empty>)}
        </>
      )}
    </div>
  );
}

function AlertFeed({ agents }) {
  const [q, setQ] = useState({});
  const res = useAsync(() => api.wazuhAlerts({ limit: 20, ...q }), [JSON.stringify(q)]);
  useDataChanged(useCallback(res.reload, [res.reload]));
  // Poll the alert feed so newly ingested Wazuh alerts appear without manual refresh.
  useEffect(() => {
    const timer = window.setInterval(() => res.reload(true), 5000);
    return () => window.clearInterval(timer);
  }, [res.reload]);
  const set = (k, v) => setQ((p) => { const n = { ...p }; if (v) n[k] = v; else delete n[k]; if (k !== 'page') delete n.page; return n; });

  return (
    <>
      <div className="filters" role="search">
        <input type="search" placeholder="Search rule, IP, host or log" onKeyDown={(e) => { if (e.key === 'Enter') set('search', e.currentTarget.value.trim()); }} aria-label="Search Wazuh alerts" />
        <Select label="Level" value={q.min_level} onChange={(v) => set('min_level', v)} options={MIN_LEVELS} />
        <Select label="Agent" value={q.agent_id} onChange={(v) => set('agent_id', v)} options={Object.fromEntries(agents.map((a) => [a.agent_id, `${a.agent_id} ${a.name}`]))} />
        <Select label="Incident" value={q.linked} onChange={(v) => set('linked', v)} options={{ true: 'Part of an incident', false: 'Not part of one' }} />
        {Object.keys(q).length > 0 && <button className="btn btn-quiet" onClick={() => setQ({})}>Clear filters</button>}
      </div>
      <ErrorNote error={res.error} onRetry={res.reload} />
      {res.loading && !res.data ? <Loading /> : res.data?.items.length ? (
        <TableWrap>
          <table className="table">
            <thead><tr><th className="when">Time</th><th>Level</th><th>Rule</th><th>Agent</th><th>Source</th><th>Incident</th></tr></thead>
            <tbody>{res.data.items.map((a) => (
              <tr key={a.id}>
                <td className="when" title={dateTime(a.detected_at)}>{timeAgo(a.detected_at)}</td>
                <td><WazuhLevel level={a.wazuh_level} /></td>
                <td>
                  <div>
                    <span className="mono muted">{a.rule_id}</span> {a.rule_name}
                    {a.full_log && <div className="wz-log mono" title={a.full_log}>{a.full_log}</div>}
                  </div>
                </td>
                <td>{a.agent_name} <span className="mono muted">{a.agent_id}</span></td>
                <td><Ip>{a.source_ip}</Ip></td>
                <td>{a.incident_code ? <Link className="code-link" to={`/incidents/${a.incident_id}`}>{a.incident_code}</Link> : <span className="muted">—</span>}</td>
              </tr>
            ))}</tbody>
          </table>
        </TableWrap>
      ) : <Empty>No Wazuh alerts match these filters.</Empty>}
      {res.data && <Pager {...res.data} noun="alerts" onPage={(p) => set('page', String(p))} />}
    </>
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
