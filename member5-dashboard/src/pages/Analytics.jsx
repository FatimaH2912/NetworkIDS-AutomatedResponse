import { useState } from 'react';
import { api } from '../services/client.js';
import { useAsync } from '../lib/useAsync.js';
import { useDataChanged } from '../lib/events.js';
import { Loading, ErrorNote, Empty, PageHead, Ip, TableWrap, Reveal, CountUp } from '../components/ui.jsx';
import { attackColors, sevColors, color } from '../theme.js';
import { pct } from '../lib/format.js';
import { ATTACK_LABELS, STATUS_LABELS, DETECTION_LABELS, DETECTION_MODES } from '@shared/constants.js';
import Breakdown from '../charts/Breakdown.jsx';
import AttacksOverTime from '../charts/AttacksOverTime.jsx';
import TopPorts from '../charts/TopPorts.jsx';

// Attack colours: distinct hues, none reused from the severity scale's meaning.
export const ATTACK_COLORS = attackColors;
const SEV_COLORS = sevColors;
const DETECTION_COLORS = { NETWORK: color.ice, WAZUH: color.lilac, HYBRID: color.teal };
const RANGES = [7, 14, 30];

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
            <AttacksOverTime data={d.over_time} />
          </Reveal>

          <div className="grid-2">
            <Breakdown title="By attack type" data={d.by_type} labels={ATTACK_LABELS} colors={ATTACK_COLORS} />
            <Breakdown title="Severity" data={d.by_severity} labels={{ CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' }} colors={SEV_COLORS} order={['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']} />
          </div>

          {d.by_detection && (
            <Breakdown title="Detected by" data={d.by_detection} labels={DETECTION_LABELS} colors={DETECTION_COLORS} order={DETECTION_MODES}
              note="Network sensor, Wazuh, or both"
              foot="Incidents seen by both are correlated: alerts from the network sensor and a Wazuh agent for the same source were merged into one incident." />
          )}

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
                <TopPorts data={d.top_ports} />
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
