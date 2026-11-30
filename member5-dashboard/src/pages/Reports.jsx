import { useState } from 'react';
import { api } from '../services/client.js';
import { PageHead, ErrorNote, Severity, Status, Ip, Attack, Field, TableWrap, Empty } from '../components/ui.jsx';
import { dateTime, dateOnly } from '../lib/format.js';
import { ATTACK_LABELS, STATUS_LABELS } from '@shared/constants.js';

const toInput = (d) => d.toISOString().slice(0, 10);

export default function Reports() {
  const [from, setFrom] = useState(toInput(new Date(Date.now() - 7 * 864e5)));
  const [to, setTo] = useState(toInput(new Date()));
  const [report, setReport] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function generate(e) {
    e.preventDefault();
    setBusy(true); setError(null);
    try {
      setReport(await api.report({ from: new Date(`${from}T00:00:00`).toISOString(), to: new Date(`${to}T23:59:59`).toISOString() }));
    } catch (err) { setError(err); } finally { setBusy(false); }
  }

  function downloadCsv() {
    const cols = ['code', 'detected_at', 'attack_type', 'severity', 'risk_score', 'status', 'source_ip', 'destination_ip', 'destination_port', 'detection_rule', 'response_taken'];
    const esc = (v) => (v == null ? '' : /[",\n]/.test(String(v)) ? `"${String(v).replace(/"/g, '""')}"` : String(v));
    const csv = [cols.join(','), ...report.incidents.map((i) => cols.map((c) => esc(i[c])).join(','))].join('\n');
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
    const a = Object.assign(document.createElement('a'), { href: url, download: `incident-report_${from}_${to}.csv` });
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="reports">
      <PageHead eyebrow="Records" title="Reports" sub="Summarise incidents and responses for a period. Generating a report is recorded in the audit log." />
      <form className="panel form-row no-print" onSubmit={generate}>
        <Field label="From"><input type="date" value={from} max={to} onChange={(e) => setFrom(e.target.value)} required /></Field>
        <Field label="To"><input type="date" value={to} min={from} onChange={(e) => setTo(e.target.value)} required /></Field>
        <button className="btn btn-primary" disabled={busy}>{busy ? 'Generating…' : 'Generate report'}</button>
        {report && <><button type="button" className="btn" onClick={() => window.print()}>Print or save as PDF</button><button type="button" className="btn" onClick={downloadCsv}>Download CSV</button></>}
      </form>
      <ErrorNote error={error} />
      {!report && !busy && <Empty>Pick a period and generate a report. It lists every incident, the responses taken and the outcome, ready to print or export as CSV.</Empty>}
      {report && (
        <article className="report-doc">
          <header>
            <h2>Incident report, {dateOnly(report.from)} to {dateOnly(report.to)}</h2>
            <p className="muted">Generated {dateTime(report.generated_at)} by {report.generated_by}. Hybrid Network Intrusion Detection and Automated Incident Response System.</p>
          </header>
          <section className="report-sum">
            <div><b>{report.summary.total}</b><span>incidents</span></div>
            <div><b>{report.summary.unique_sources}</b><span>distinct sources</span></div>
            <div><b>{report.summary.avg_risk}</b><span>average risk</span></div>
            <div><b>{report.summary.by_severity.CRITICAL}</b><span>critical</span></div>
            <div><b>{report.summary.responses.BLOCK_IP || 0}</b><span>IPs blocked</span></div>
          </section>
          <section className="report-cols">
            <Breakdown title="By attack" data={report.summary.by_type} labels={ATTACK_LABELS} />
            <Breakdown title="By status" data={report.summary.by_status} labels={STATUS_LABELS} />
            <Breakdown title="By severity" data={report.summary.by_severity} labels={{ CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' }} />
          </section>
          <h3>Incidents</h3>
          {report.incidents.length ? (
            <TableWrap><table className="table table-tight">
              <thead><tr><th>Incident</th><th>Detected</th><th>Attack</th><th>Risk</th><th>Source</th><th>Status</th><th>Response</th></tr></thead>
              <tbody>{report.incidents.map((i) => (
                <tr key={i.id}><td>{i.code} <Severity level={i.severity} /></td><td>{dateTime(i.detected_at)}</td><td><Attack type={i.attack_type} /></td><td>{i.risk_score}</td><td><Ip>{i.source_ip}</Ip></td><td><Status status={i.status} /></td><td className="small">{i.response_taken || '—'}</td></tr>
              ))}</tbody>
            </table></TableWrap>
          ) : <p>No incidents in this period.</p>}
        </article>
      )}
    </div>
  );
}

const Breakdown = ({ title, data, labels }) => (
  <div>
    <h4>{title}</h4>
    <dl className="kv">{Object.entries(data).map(([k, v]) => <div key={k}><dt>{labels[k] || k}</dt><dd>{v}</dd></div>)}</dl>
  </div>
);
