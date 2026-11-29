import { useState } from 'react';
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis, Legend } from 'recharts';
import { api } from '../services/client.js';
import { useAsync } from '../lib/useAsync.js';
import { useDataChanged } from '../lib/events.js';
import { Loading, ErrorNote, Empty, PageHead, Ip, TableWrap, Reveal, CountUp } from '../components/ui.jsx';
import { attackColors, sevColors, chart, color } from '../theme.js';
import { dayLabel, pct } from '../lib/format.js';
import { ATTACK_LABELS, STATUS_LABELS } from '@shared/constants.js';

// Attack colours: distinct hues, none reused from the severity scale's meaning.
export const ATTACK_COLORS = attackColors;
const SEV_COLORS = sevColors;
const RANGES = [7, 14, 30];
const PORT_NAMES = { 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 135: 'RPC', 139: 'NetBIOS', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 993: 'IMAPS', 1433: 'MSSQL', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC', 8080: 'HTTP alt', 8443: 'HTTPS alt' };

export default function Analytics() {
  const [days, setDays] = useState(14);
  const res = useAsync(() => api.analytics({ days }), [days]);
  useDataChanged(res.reload);
  const d = res.data;

  return (
    <div>
      <PageHead eyebrow="Analysis" title="Attack analytics" sub={d ? `${d.total} incidents in the last ${d.days} days, average risk ${d.avg_risk}.` : ' '}>
        <div className="seg" role="group" aria-label="Time range">
          {RANGES.map((r) => <button key={r} className={r === days ? 'on' : ''} aria-pressed={r === days} onClick={() => setDays(r)}>{r} days</button>)}
        </div>
      </PageHead>
      <ErrorNote error={res.error} onRetry={res.reload} />
      {!d ? <Loading /> : (
        <>
          <Reveal className="panel">
            <header className="panel-head"><h2>Attacks over time</h2></header>
            <ResponsiveContainer width="100%" height={260}>
              <BarChart data={d.over_time} margin={{ top: 8, right: 8, bottom: 0, left: -16 }}>
                <CartesianGrid vertical={false} stroke={chart.grid} />
                <XAxis dataKey="date" tickFormatter={dayLabel} tick={chart.tick} stroke={chart.grid} interval="preserveStartEnd" minTickGap={28} />
                <YAxis allowDecimals={false} tick={chart.tick} stroke={chart.grid} />
                <Tooltip contentStyle={chart.tooltip} labelStyle={chart.tooltipLabel} itemStyle={chart.tooltipItem} cursor={chart.cursor} labelFormatter={dayLabel} formatter={(v, k) => [v, ATTACK_LABELS[k]]} />
                <Legend formatter={(k) => <span style={{ color: color.mist }}>{ATTACK_LABELS[k]}</span>} iconType="circle" iconSize={8} wrapperStyle={{ fontSize: 13, paddingTop: 8 }} />
                {Object.keys(ATTACK_LABELS).map((k) => <Bar key={k} dataKey={k} stackId="a" fill={ATTACK_COLORS[k]} isAnimationActive={false} maxBarSize={28} />)}
              </BarChart>
            </ResponsiveContainer>
          </Reveal>

          <div className="grid-2">
            <Breakdown title="By attack type" data={d.by_type} labels={ATTACK_LABELS} colors={ATTACK_COLORS} />
            <Breakdown title="Severity" data={d.by_severity} labels={{ CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' }} colors={SEV_COLORS} order={['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']} />
          </div>

          <div className="split">
            <Reveal className="panel">
              <header className="panel-head"><h2>Top source IPs</h2></header>
              {d.masked ? <Empty>Source addresses are limited to analysts and administrators.</Empty> : d.top_sources.length ? (
                <TableWrap><table className="table table-tight">
                  <thead><tr><th>Source</th><th>Incidents</th><th>Highest risk</th><th>Attacks seen</th></tr></thead>
                  <tbody>{d.top_sources.map((s) => (
                    <tr key={s.ip}><td><Ip>{s.ip}</Ip></td><td>{s.incidents}</td><td>{s.max_risk}</td><td>{s.types.map((t) => ATTACK_LABELS[t]).join(', ')}</td></tr>
                  ))}</tbody>
                </table></TableWrap>
              ) : <Empty>No incidents in this range.</Empty>}
            </Reveal>
            <Reveal className="panel">
              <header className="panel-head"><h2>Most targeted ports</h2></header>
              {d.top_ports.length ? (
                <ResponsiveContainer width="100%" height={Math.max(160, d.top_ports.length * 28)}>
                  <BarChart data={d.top_ports.map((p) => ({ ...p, name: `${p.port}${PORT_NAMES[p.port] ? ` ${PORT_NAMES[p.port]}` : ''}` }))} layout="vertical" margin={{ top: 0, right: 16, bottom: 0, left: 8 }}>
                    <XAxis type="number" allowDecimals={false} tick={chart.tick} stroke={chart.grid} />
                    <defs><linearGradient id="an-ports" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stopColor={color.violet} /><stop offset="1" stopColor={color.lilac} /></linearGradient></defs>
                    <YAxis type="category" dataKey="name" width={110} tick={chart.tick} stroke={chart.grid} />
                    <Tooltip contentStyle={chart.tooltip} labelStyle={chart.tooltipLabel} itemStyle={chart.tooltipItem} cursor={chart.cursor} formatter={(v) => [v, 'Incidents']} />
                    <Bar dataKey="count" fill="url(#an-ports)" barSize={12} radius={[0, 6, 6, 0]} isAnimationActive={false} />
                  </BarChart>
                </ResponsiveContainer>
              ) : <Empty>No port data in this range.</Empty>}
            </Reveal>
          </div>

          <Reveal className="panel">
            <header className="panel-head"><h2>Outcomes</h2></header>
            <div className="outcomes">
              <div><b><CountUp value={pct(d.containment_rate)} /></b><span>contained or resolved</span></div>
              <div><b><CountUp value={pct(d.false_positive_rate)} /></b><span>closed as false positives</span></div>
              {Object.entries(d.by_status).map(([k, v]) => <div key={k}><b>{v}</b><span>{STATUS_LABELS[k].toLowerCase()}</span></div>)}
            </div>
          </Reveal>
        </>
      )}
    </div>
  );
}

function Breakdown({ title, data, labels, colors, order, foot }) {
  const keys = order || Object.keys(data);
  const total = keys.reduce((a, k) => a + (data[k] || 0), 0) || 1;
  return (
    <Reveal className="panel">
      <header className="panel-head"><h2>{title}</h2></header>
      <div className="stack-bar" role="img" aria-label={keys.map((k) => `${labels[k]} ${data[k]}`).join(', ')}>
        {keys.map((k) => <span key={k} style={{ flexGrow: data[k] || 0, background: colors[k] }} />)}
      </div>
      <ul className="legend-list">
        {keys.map((k) => <li key={k}><i style={{ background: colors[k] }} /><span>{labels[k]}</span><b>{data[k] || 0}</b><span className="muted">{Math.round(((data[k] || 0) / total) * 100)}%</span></li>)}
      </ul>
      {foot && <p className="muted small">{foot}</p>}
    </Reveal>
  );
}
