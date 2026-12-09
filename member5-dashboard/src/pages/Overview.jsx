import { useEffect, useMemo, useRef } from 'react';
import { Link } from 'react-router-dom';
import { Area, Bar, ComposedChart, ResponsiveContainer, Tooltip, XAxis, YAxis, CartesianGrid } from 'recharts';
import { api } from '../services/client.js';
import { useAsync } from '../lib/useAsync.js';
import { useDataChanged } from '../lib/events.js';
import { useAuth } from '../lib/auth.jsx';
import { Strip, Loading, ErrorNote, Empty, PageHead, Reveal, CountUp } from '../components/ui.jsx';
import Constellation from '../components/Constellation.jsx';
import { StarGlyph } from '../components/Sky.jsx';
import { compact, bytes, hourLabel } from '../lib/format.js';
import { ATTACK_LABELS } from '@shared/constants.js';
import { color, chart, attackColors } from '../theme.js';

const LANES = [
  { status: 'NEW', title: 'New', hint: 'Not yet picked up' },
  { status: 'INVESTIGATING', title: 'Investigating', hint: 'An analyst is on it' },
  { status: 'CONTAINED', title: 'Contained', hint: 'Source blocked or isolated' },
];

export default function Overview() {
  const { can } = useAuth();
  const ov = useAsync(() => api.overview(), []);
  const open = useAsync(() => api.incidents({ open: 'true', limit: 60, sort: 'risk_score' }), []);
  useDataChanged(ov.reload);
  useDataChanged(open.reload);
  // Keep the overview synchronized with incidents ingested by the external pipeline.
  useEffect(() => {
    const timer = window.setInterval(() => {
      ov.reload(true);
      open.reload(true);
    }, 5000);
    return () => window.clearInterval(timer);
  }, [ov.reload, open.reload]);
  // Remember which incidents were already on the board, so only new arrivals drop in.
  const seen = useRef(null);
  const items = useMemo(() => open.data?.items || [], [open.data]);
  const fresh = useMemo(() => new Set(seen.current ? items.filter((i) => !seen.current.has(i.id)).map((i) => i.id) : []), [items]);
  useEffect(() => { if (open.data) seen.current = new Set([...(seen.current || []), ...items.map((i) => i.id)]); }, [open.data, items]);

  if (ov.loading && !ov.data) return <Loading label="Loading the board" />;
  if (ov.error && !ov.data) return <ErrorNote error={ov.error} onRetry={ov.reload} />;
  const { totals: t, traffic_trend, by_type } = ov.data;
  const delta = t.incidents_24h - t.incidents_prev_24h;
  const state = t.critical_open ? 'crit' : t.active_alerts ? 'warn' : 'ok';

  return (
    <div className="overview">
      <PageHead masked title="Monitored network" sub="Each open incident is a comet from its source to the host it hit. Brighter and thicker means riskier. Select one to open it.">
        <div className={`ov-status is-${state}`} role="status">
          <p>
            {state === 'crit' ? <>{t.critical_open} critical {t.critical_open === 1 ? 'incident' : 'incidents'} in flight, {t.active_alerts} waiting for an analyst.</>
              : state === 'warn' ? <>{t.active_alerts} waiting for an analyst, none of them critical.</>
              : <>All clear. Nothing is waiting for an analyst.</>}
          </p>
          {can('incidents:view') && t.active_alerts > 0 && <Link className="link" to="/incidents?sort=risk_score">Show the riskiest first</Link>}
        </div>
      </PageHead>

      <section className="ov-sky" aria-label="Open incidents as a star chart">
        {open.loading && !open.data ? <Loading label="Charting the sky" /> : <Constellation items={items} />}
        <ul className="ov-legend" aria-label="Severity key">
          {[['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']].map(([k, v]) => <li key={k} className={`sev-${k}`}><StarGlyph sev={k} />{v}</li>)}
          <li className="ov-legend-host"><i />Protected host</li>
        </ul>
      </section>

      <Reveal className="instruments" aria-label="Key figures">
        <Instrument value={t.active_alerts} label="Awaiting action" note="New or under investigation" tone={t.active_alerts ? 'warn' : null} />
        <Instrument value={t.blocked_ips} label="IPs blocked now" note="Temporary blocklist" />
        <Instrument value={t.incidents_24h} label="Incidents, last 24 h" note={delta === 0 ? 'Same as the day before' : `${delta > 0 ? '+' : ''}${delta} on the day before`} />
        <Instrument value={compact(t.packets_24h)} label="Packets watched, 24 h" note={`${bytes(t.bytes_24h)} across ${compact(t.flows_24h)} flows`} />
        <Instrument value={t.total_incidents} label="Incidents on record" note="All statuses" />
      </Reveal>

      <section className="lanes" aria-label="Open incidents by status">
        {LANES.map((lane, li) => {
          const laneItems = items.filter((i) => i.status === lane.status);
          return (
            <Reveal as="div" key={lane.status} delay={li * 0.08} className="lane" data-lane={lane.status.toLowerCase()}>
              <header>
                <h2>{lane.title}</h2>
                <span className="lane-count">{laneItems.length}</span>
                <span className="lane-hint">{lane.hint}</span>
              </header>
              <div className="lane-body">
                {open.loading && !open.data ? <Loading /> : laneItems.length ? laneItems.map((i) => <Strip key={i.id} inc={i} fresh={fresh.has(i.id)} />) : <Empty>Nothing here.</Empty>}
              </div>
            </Reveal>
          );
        })}
      </section>

      <section className="split split-charts">
        <Reveal as="div" className="panel panel-chart">
          <header className="panel-head"><h2>Traffic and detections, last 24 hours</h2><span className="legend"><span><i className="lg-traffic" />Packets</span><span><i className="lg-inc" />Incidents</span></span></header>
          <ResponsiveContainer width="100%" height={300}>
            <ComposedChart data={traffic_trend} margin={{ top: 8, right: 8, bottom: 0, left: -8 }}>
              <defs>
                <linearGradient id="ov-traffic" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0" stopColor={color.lilac} stopOpacity={0.4} /><stop offset="0.7" stopColor={color.violet} stopOpacity={0.08} /><stop offset="1" stopColor={color.violet} stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid vertical={false} stroke={chart.grid} />
              <XAxis dataKey="hour" tickFormatter={hourLabel} tick={chart.tick} interval={3} stroke={chart.grid} />
              <YAxis yAxisId="p" tickFormatter={compact} tick={chart.tick} width={48} stroke={chart.grid} />
              <YAxis yAxisId="i" orientation="right" allowDecimals={false} tick={chart.tick} width={28} stroke={chart.grid} />
              <Tooltip contentStyle={chart.tooltip} labelStyle={chart.tooltipLabel} itemStyle={chart.tooltipItem} cursor={chart.cursor} labelFormatter={hourLabel} formatter={(v, n) => [n === 'packets' ? compact(v) : v, n === 'packets' ? 'Packets' : 'Incidents']} />
              <Area yAxisId="p" dataKey="packets" type="monotone" stroke={color.lilac} fill="url(#ov-traffic)" strokeWidth={2} isAnimationActive={false} />
              <Bar yAxisId="i" dataKey="incidents" fill={color.coral} barSize={5} radius={[3, 3, 0, 0]} isAnimationActive={false} />
            </ComposedChart>
          </ResponsiveContainer>
        </Reveal>
        <Reveal as="div" delay={0.1} className="panel panel-bars">
          <header className="panel-head"><h2>Open incidents by attack</h2></header>
          <ul className="bars">
            {Object.entries(by_type).map(([k, v]) => {
              const max = Math.max(1, ...Object.values(by_type));
              return <li key={k}><span>{ATTACK_LABELS[k]}</span><span className="bar"><span style={{ width: `${(v / max) * 100}%`, background: attackColors[k] }} /></span><b>{v}</b></li>;
            })}
          </ul>
          {can('incidents:view') && <Link className="link" to="/incidents">See all incidents</Link>}
        </Reveal>
      </section>
    </div>
  );
}

function Instrument({ value, label, note, tone }) {
  return (
    <div className={`instrument ${tone ? `tone-${tone}` : ''}`}>
      <b><CountUp value={value} /></b>
      <span className="ins-label">{label}</span>
      <span className="ins-note">{note}</span>
    </div>
  );
}
