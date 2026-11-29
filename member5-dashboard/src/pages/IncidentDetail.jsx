import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api } from '../services/client.js';
import { useAsync } from '../lib/useAsync.js';
import { useAuth } from '../lib/auth.jsx';
import { notifyDataChanged } from '../lib/events.js';
import { Severity, Status, Attack, Ip, RiskRuler, SourceTags, WazuhLevel, Loading, ErrorNote, Empty, TableWrap, Reveal } from '../components/ui.jsx';
import { dateTime, timeAgo, bytes, METRIC_LABELS, metricValue } from '../lib/format.js';
import { STATUS_LABELS } from '@shared/constants.js';
import { Icon } from '../components/icons.jsx';

// Button wording for each lifecycle move.
const MOVE = { INVESTIGATING: 'Start investigating', CONTAINED: 'Mark contained', RESOLVED: 'Resolve', FALSE_POSITIVE: 'Mark false positive' };
const REOPEN = 'Reopen';
const DONE = { 'Start investigating': 'You are now investigating this incident.', 'Mark contained': 'Incident marked contained.', Resolve: 'Incident resolved.', 'Mark false positive': 'Incident closed as a false positive.', Reopen: 'Incident reopened.', 'Block source': 'Source blocked.', 'Unblock source': 'Source unblocked.', 'Mark suspicious': 'Source marked suspicious.' };

export default function IncidentDetail() {
  const { id } = useParams();
  const { can } = useAuth();
  const res = useAsync(() => api.incident(id), [id]);

  if (res.loading && !res.data) return <Loading label="Opening incident" />;
  if (res.error && !res.data) return <><BackLink /><ErrorNote error={res.error} onRetry={res.reload} /></>;
  const { incident: inc, alerts, evidence, timeline, responses, source_block, allowed_transitions } = res.data;
  const refresh = () => { res.reload(true); notifyDataChanged(); };

  return (
    <div className="incident">
      <BackLink />
      <header className="inc-head" data-sev={inc.severity.toLowerCase()}>
        <div className="inc-title">
          <p className="inc-meta"><span className="mono">{inc.code}</span><Severity level={inc.severity} /><Status status={inc.status} /><SourceTags sources={inc.sources} /></p>
          <h1><Attack type={inc.attack_type} /></h1>
          <p className="sub">Detected {dateTime(inc.detected_at)} ({timeAgo(inc.detected_at)}){inc.detection_rule && <> by rule <span className="mono">{inc.detection_rule}</span></>}</p>
          {!inc.redacted && inc.source_ip && (
            <div className="inc-route" aria-label={`From ${inc.source_ip} to ${inc.destination_ip}`}>
              <span className="mono">{inc.source_ip}</span>
              <svg viewBox="0 0 200 24" preserveAspectRatio="none" aria-hidden="true"><path pathLength="1" d="M2 18 Q100 -6 196 14" /><circle cx="196" cy="14" r="3.5" /></svg>
              <span className="mono">{inc.destination_ip}{inc.destination_port != null && `:${inc.destination_port}`}</span>
            </div>
          )}
        </div>
        <div className="inc-risk"><RiskRuler score={inc.risk_score} size="lg" /></div>
      </header>

      {inc.redacted ? (
        <div className="note">Addresses, evidence and the detection details of this incident are limited to analysts and administrators.</div>
      ) : (
        <>
          {can('incidents:update') && <Actions inc={inc} allowed={allowed_transitions} block={source_block} onDone={refresh} />}

          <section className="facts" aria-label="Incident details">
            <Fact k="Source"><Ip>{inc.source_ip}</Ip>{inc.source_port != null && <span className="mono muted">:{inc.source_port}</span>}</Fact>
            <Fact k="Destination"><Ip>{inc.destination_ip}</Ip>{inc.destination_port != null && <span className="mono muted">:{inc.destination_port}</span>}</Fact>
            <Fact k="Protocol">{inc.protocol || '—'}</Fact>
            <Fact k="Detection rule"><span className="mono">{inc.detection_rule}</span></Fact>
            <Fact k="Confidence">{inc.confidence != null ? `${Math.round(inc.confidence * 100)}%` : '—'}</Fact>
            <Fact k="Assigned to">{inc.assigned_to || <span className="muted">Nobody yet</span>}</Fact>
            <Fact k="Response taken">{inc.response_taken || <span className="muted">None</span>}</Fact>
            <Fact k="Source on blocklist">{source_block ? <>{source_block.status === 'ACTIVE' ? 'Yes' : source_block.status.toLowerCase().replace('_', ' ')}, until {dateTime(source_block.expires_at)}</> : 'No'}</Fact>
          </section>

          <div className="split">
            <Reveal className="panel">
              <header className="panel-head"><h2>What triggered it</h2></header>
              <dl className="kv">
                {Object.entries(inc.metrics || {}).map(([k, v]) => <div key={k}><dt>{METRIC_LABELS[k] || k}</dt><dd>{metricValue(k, v)}</dd></div>)}
              </dl>
              {inc.score_breakdown && Object.keys(inc.score_breakdown).length > 0 && (
                <>
                  <h3>How the risk score adds up</h3>
                  <dl className="kv">
                    {Object.entries(inc.score_breakdown).map(([k, v]) => <div key={k}><dt>{k.replace(/_/g, ' ')}</dt><dd>{typeof v !== 'number' ? String(v) : /factor|multiplier/.test(k) ? `×${v}` : `${v < 0 ? '−' : '+'}${Math.abs(v)}`}</dd></div>)}
                  </dl>
                </>
              )}
            </Reveal>
            <Reveal className="panel">
              <header className="panel-head"><h2>Evidence</h2><span className="muted">Packet captures come from Wireshark/TShark</span></header>
              {evidence.length ? (
                <ul className="evidence">
                  {evidence.map((e) => (
                    <li key={e.id}>
                      <b>{e.type === 'PCAP' ? 'TShark packet capture' : e.type === 'LOG' ? 'Log file' : 'Other evidence'}</b>
                      <span className="mono">{e.reference}</span>
                      <span className="muted">{e.captured_at ? `Captured ${dateTime(e.captured_at)}, ` : ''}{e.size_bytes ? `${bytes(e.size_bytes)}, ` : ''}{e.status.toLowerCase()}</span>
                      {e.sha256 && <span className="mono hash" title="SHA-256 of the capture file, for integrity checks">sha256 {e.sha256.slice(0, 16)}…</span>}
                    </li>
                  ))}
                </ul>
              ) : <Empty>No evidence is attached to this incident.</Empty>}
            </Reveal>
          </div>

          <Reveal className="panel">
            <header className="panel-head"><h2>Source alerts</h2><span className="muted">{alerts.length} alert{alerts.length === 1 ? '' : 's'} merged into this incident</span></header>
            <TableWrap>
              <table className="table">
                <thead><tr><th>From</th><th>Rule</th><th>Alert ID</th><th>Target</th><th>Time</th></tr></thead>
                <tbody>
                  {alerts.map((a) => (
                    <tr key={a.id}>
                      <td><SourceTags sources={[a.source || 'network']} /></td>
                      <td>
                        <div>
                          {a.source === 'wazuh' && <><WazuhLevel level={a.wazuh_level} /> <span className="mono muted">{a.rule_id}</span> </>}
                          {a.rule_name || a.rule_id}
                          {a.source === 'wazuh' && a.agent_name && <div className="muted small">Agent {a.agent_id} {a.agent_name}</div>}
                          {a.full_log && <div className="wz-log mono" title={a.full_log}>{a.full_log}</div>}
                        </div>
                      </td>
                      <td className="mono">{a.alert_id}</td>
                      <td><Ip>{a.destination_ip}</Ip></td>
                      <td className="when">{dateTime(a.detected_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableWrap>
          </Reveal>

          <Reveal className="panel">
            <header className="panel-head"><h2>Timeline</h2></header>
            <ol className="timeline">
              {timeline.map((e) => (
                <li key={e.id} data-type={e.type.toLowerCase()}>
                  <time dateTime={e.at}>{dateTime(e.at)}</time>
                  <span>
                    <b>{e.type === 'STATUS_CHANGED' ? `${STATUS_LABELS[e.from_status] || 'New'} to ${STATUS_LABELS[e.to_status]}` : e.type === 'CREATED' ? 'Incident created' : e.type === 'RESPONSE' ? 'Response' : e.type === 'ALERT_MERGED' ? 'Alerts merged' : 'Note'}</b>
                    {e.note && <>: {e.note}</>}
                  </span>
                  <span className="muted">{e.actor}</span>
                </li>
              ))}
            </ol>
            {responses.length > 0 && <p className="muted">{responses.length} response action{responses.length === 1 ? '' : 's'} recorded for this incident. See Response for the full log.</p>}
          </Reveal>
        </>
      )}
    </div>
  );
}

const BackLink = () => <Link className="back" to="/incidents"><Icon name="back" size={16} />Incidents</Link>;
const Fact = ({ k, children }) => <div className="fact"><span>{k}</span><b>{children}</b></div>;

function Actions({ inc, allowed, block, onDone }) {
  const { can } = useAuth();
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);
  const [done, setDone] = useState(null);

  async function run(label, fn) {
    setBusy(label); setError(null); setDone(null);
    try { await fn(); setDone(label); setNote(''); onDone(); } catch (e) { setError(e); } finally { setBusy(null); }
  }
  const reopen = (s) => ['RESOLVED', 'FALSE_POSITIVE'].includes(inc.status) && s === 'INVESTIGATING';

  return (
    <section className="actions" aria-label="Actions">
      <div className="actions-row">
        <input className="note-input" placeholder="Note for the timeline (optional)" value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} aria-label="Note for the timeline" />
        {allowed.map((s) => (
          <button key={s} className={`btn ${s === 'CONTAINED' || s === 'RESOLVED' ? 'btn-primary' : ''}`} disabled={!!busy}
            onClick={() => run(reopen(s) ? REOPEN : MOVE[s], () => api.setStatus(inc.id, { status: s, note: note || undefined }))}>
            {busy === (reopen(s) ? REOPEN : MOVE[s]) ? 'Saving…' : reopen(s) ? REOPEN : MOVE[s]}
          </button>
        ))}
      </div>
      {can('responses:perform') && (
        <div className="actions-row">
          {!block && <button className="btn btn-danger" disabled={!!busy} onClick={() => run('Block source', () => api.block({ ip: inc.source_ip, incident_id: inc.id, duration_minutes: 60, reason: note || `Manual block for ${inc.code}` }))}>{busy === 'Block source' ? 'Blocking…' : 'Block source for 1 hour'}</button>}
          {block && block.status === 'ACTIVE' && <button className="btn" disabled={!!busy} onClick={() => run('Unblock source', () => api.unblock(block.id))}>{busy === 'Unblock source' ? 'Unblocking…' : 'Unblock source'}</button>}
          <button className="btn btn-quiet" disabled={!!busy} onClick={() => run('Mark suspicious', () => api.markSuspicious({ ip: inc.source_ip, incident_id: inc.id }))}>Mark source suspicious</button>
          <span className="muted">Blocks apply only inside the controlled test network and are written to the audit log.</span>
        </div>
      )}
      {error && <div className="note note-error" role="alert">{error.message}{error.errors && `: ${error.errors.map((x) => x.message).join(', ')}`}</div>}
      {done && !error && <div className="note note-ok" role="status">{DONE[done] || 'Saved.'}</div>}
    </section>
  );
}
