import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { ATTACK_LABELS } from '@shared/constants.js';
import { timeAgo } from '../lib/format.js';
import { color, sevColors } from '../theme.js';
import { seeded } from './Sky.jsx';

// The monitored network as a star chart.
//   protected hosts = the stars of one constellation, joined by faint lines
//   attack sources  = lone stars at the western edge of the sky
//   open incidents  = comets from a source to the host it hit;
//                     colour and width follow severity and risk
// Each comet links to its incident. Hover or focus shows the details.
// For roles that can't see addresses, hosts are replaced by attack types.

const SEV_ORDER = { LOW: 0, MEDIUM: 1, HIGH: 2, CRITICAL: 3 };

export default function Constellation({ items, decorative = false, minHeight }) {
  const wrap = useRef(null);
  const [w, setW] = useState(960);
  const [hot, setHot] = useState(null);       // incident id
  const [hotHost, setHotHost] = useState(null); // target key

  useEffect(() => {
    const el = wrap.current; if (!el) return undefined;
    const ro = new ResizeObserver(([e]) => setW(Math.max(300, Math.round(e.contentRect.width))));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const narrow = w < 640;
  const h = Math.max(minHeight || 0, narrow ? 420 : 500);

  const chart = useMemo(() => layout(items, w, h, narrow), [items, w, h, narrow]);
  const shown = chart.comets.find((c) => c.inc.id === hot);
  const lit = (c) => (hot ? c.inc.id === hot : hotHost ? c.tKey === hotHost : null);

  return (
    <div ref={wrap} className={`constellation ${hot || hotHost ? 'has-hot' : ''} ${decorative ? 'is-decorative' : ''}`} style={{ height: h }}
      onPointerLeave={() => { setHot(null); setHotHost(null); }} aria-hidden={decorative || undefined}>
      <svg className="cn-svg" viewBox={`0 0 ${w} ${h}`} width={w} height={h}
        role={decorative ? undefined : 'group'} aria-label={decorative ? undefined : `Star chart of ${items.length} open incidents. Each comet links to its incident.`}>
        <defs>
          <radialGradient id="cn-host-halo"><stop offset="0" stopColor={color.teal} stopOpacity=".55" /><stop offset="1" stopColor={color.teal} stopOpacity="0" /></radialGradient>
          <radialGradient id="cn-src-halo"><stop offset="0" stopColor={color.star} stopOpacity=".35" /><stop offset="1" stopColor={color.star} stopOpacity="0" /></radialGradient>
          {chart.comets.map((c) => (
            <linearGradient key={c.inc.id} id={`cg-${c.inc.id}`} gradientUnits="userSpaceOnUse" x1={c.sx} y1={c.sy} x2={c.tx} y2={c.ty}>
              <stop offset="0" stopColor={c.color} stopOpacity="0" />
              <stop offset=".6" stopColor={c.color} stopOpacity=".28" />
              <stop offset="1" stopColor={c.color} stopOpacity="1" />
            </linearGradient>
          ))}
        </defs>

        {/* faint background stars that belong to this chart */}
        <g className="cn-dust">{chart.dust.map((d, i) => <circle key={i} cx={d.x} cy={d.y} r={d.r} opacity={d.o} />)}</g>

        {/* captions, in the manner of an old star atlas */}
        {!narrow && <text className="cn-caption" x={chart.srcCaptionX} y={30}>Sources</text>}
        {chart.targets.length > 0 && <text className="cn-caption" x={chart.hostCaption.x} y={chart.hostCaption.y} textAnchor="middle">{chart.redacted ? 'Attack types' : 'Protected hosts'}</text>}

        {/* the protected network's own figure */}
        <g className="cn-figure">{chart.figure.map(([a, b], i) => <line key={i} x1={a.x} y1={a.y} x2={b.x} y2={b.y} />)}</g>

        {/* comets, quietest first so the hottest draw on top */}
        <g className="cn-comets">
          {chart.comets.map((c) => {
            const body = (
              <>
                <path className="cn-hit" d={c.d} />
                <path className="cn-tail" d={c.d} pathLength="1" stroke={`url(#cg-${c.inc.id})`} strokeWidth={c.width} style={{ animationDelay: `${c.delay}ms` }} />
                <circle className="cn-head" cx={c.tx} cy={c.ty} r={c.width + 1.6} fill={c.color} style={{ animationDelay: `${c.delay + 900}ms` }} />
              </>
            );
            const cls = `cn-comet sev-${c.sev} ${lit(c) === true ? 'is-lit' : ''}`;
            if (decorative) return <g key={c.inc.id} className={cls}>{body}</g>;
            return (
              <Link key={c.inc.id} to={`/incidents/${c.inc.id}`} className={cls}
                aria-label={`${c.inc.code}, ${ATTACK_LABELS[c.inc.attack_type]}, risk ${c.inc.risk_score}, ${timeAgo(c.inc.detected_at)}`}
                onMouseEnter={() => setHot(c.inc.id)} onFocus={() => setHot(c.inc.id)} onBlur={() => setHot(null)}>
                {body}
              </Link>
            );
          })}
        </g>

        {/* sources */}
        <g className="cn-sources">
          {chart.sources.map((s) => (
            <g key={s.key} transform={`translate(${s.x} ${s.y})`}>
              <circle r="9" fill="url(#cn-src-halo)" />
              <circle r={2.2} className="cn-src-star" />
              {!narrow && <text x="10" y="4" className="cn-label cn-label-src">{s.label}</text>}
            </g>
          ))}
        </g>

        {/* protected hosts */}
        <g className="cn-hosts">
          {chart.targets.map((t) => (
            <g key={t.key} transform={`translate(${t.x} ${t.y})`} className={`cn-host ${t.critical ? 'is-critical' : ''} ${hotHost === t.key ? 'is-lit' : ''}`}
              onMouseEnter={decorative ? undefined : () => { setHot(null); setHotHost(t.key); }}>
              <circle r={t.r * 3.2} fill="url(#cn-host-halo)" />
              {t.critical && <circle r={t.r + 4} className="cn-pulse" />}
              <circle r={t.r} className="cn-host-star" />
              <text y={t.r + 16} textAnchor="middle" className="cn-label">{t.label}</text>
              <text y={t.r + 30} textAnchor="middle" className="cn-count">{t.count} open</text>
            </g>
          ))}
        </g>
      </svg>

      {/* critical comets keep travelling, so the eye finds them first */}
      {chart.comets.filter((c) => c.sev === 'critical').map((c, i) => (
        <i key={c.inc.id} className="cn-fly" style={{ offsetPath: `path('${c.d}')`, animationDelay: `${1.6 + i * 0.7}s`, '--c': c.color }} aria-hidden="true" />
      ))}

      {shown && !decorative && (
        <div className="cn-tip" style={{ left: shown.tx, top: shown.ty }} data-flip={shown.tx > w * 0.6 ? 'left' : 'right'} aria-hidden="true">
          <span className="cn-tip-head"><b>{ATTACK_LABELS[shown.inc.attack_type]}</b><span className={`cn-tip-risk sev-${shown.sev}`}>{shown.inc.risk_score}</span></span>
          <span className="mono">{shown.inc.code}</span>
          {!shown.inc.redacted && <span className="mono">{shown.inc.source_ip} to {shown.inc.destination_ip}{shown.inc.destination_port != null ? `:${shown.inc.destination_port}` : ''}</span>}
          <span className="muted">{timeAgo(shown.inc.detected_at)}</span>
        </div>
      )}

      {!items.length && <p className="cn-clear">No open incidents. The sky over the network is clear.</p>}
    </div>
  );
}

function layout(items, w, h, narrow) {
  const redacted = items.some((i) => i.redacted || !i.destination_ip);
  const tKeyOf = (i) => (redacted ? `t:${i.attack_type}` : i.destination_ip);
  const sKeyOf = (i) => (redacted ? 's:hidden' : i.source_ip || 's:unknown');

  // targets (protected hosts)
  const tMap = new Map();
  items.forEach((i) => {
    const k = tKeyOf(i);
    const t = tMap.get(k) || { key: k, label: redacted ? ATTACK_LABELS[i.attack_type] : i.destination_ip, count: 0, critical: false };
    t.count += 1; if (i.severity === 'CRITICAL') t.critical = true;
    tMap.set(k, t);
  });
  const targets = [...tMap.values()].sort((a, b) => a.key.localeCompare(b.key, undefined, { numeric: true }));
  const cx = narrow ? w * 0.56 : w * 0.66;
  const cy = h * 0.47;
  const rx = Math.min(narrow ? w * 0.26 : w * 0.21, 300);
  const ry = h * (narrow ? 0.27 : 0.29);
  targets.forEach((t, i) => {
    const n = targets.length;
    const j = ((hash(t.key) % 100) / 100 - 0.5) * 0.5;
    const a = n === 1 ? 0 : -Math.PI / 2 + (i / n) * Math.PI * 2 + j;
    const rr = n === 1 ? 0 : 0.78 + ((hash(`${t.key}r`) % 100) / 100) * 0.3;
    t.x = cx + Math.cos(a) * rx * rr;
    t.y = cy + Math.sin(a) * ry * rr;
    t.r = 3 + Math.min(t.count, 6) * 0.7;
  });
  const figure = [];
  if (targets.length >= 2) {
    for (let i = 0; i < targets.length - (targets.length === 2 ? 1 : 0); i += 1) figure.push([targets[i], targets[(i + 1) % targets.length]]);
    if (targets.length >= 5) figure.push([targets[0], targets[2]]);
  }

  // sources, down the western edge
  const sMap = new Map();
  items.forEach((i) => { const k = sKeyOf(i); if (!sMap.has(k)) sMap.set(k, { key: k, label: k.startsWith('s:') ? 'Hidden' : k }); });
  const sources = [...sMap.values()].sort((a, b) => a.key.localeCompare(b.key, undefined, { numeric: true }));
  const top = narrow ? 28 : 56;
  const span = h - top - (narrow ? 40 : 84);
  sources.forEach((s, j) => {
    s.x = (narrow ? w * 0.08 : w * 0.06) + ((hash(s.key) % 100) / 100) * (narrow ? w * 0.1 : w * 0.12);
    s.y = top + (sources.length === 1 ? span / 2 : (j / (sources.length - 1)) * span);
  });

  // comets
  const comets = items
    .map((inc) => {
      const s = sMap.get(sKeyOf(inc)); const t = tMap.get(tKeyOf(inc));
      const sev = (inc.severity || 'LOW').toLowerCase();
      const dx = t.x - s.x; const dy = t.y - s.y;
      const bend = (hash(String(inc.id)) % 2 ? 1 : -1) * (0.12 + (hash(`${inc.id}b`) % 100) / 900);
      const mx = (s.x + t.x) / 2 - dy * bend; const my = (s.y + t.y) / 2 + dx * bend;
      return {
        inc, sev, tKey: t.key, sx: s.x, sy: s.y, tx: t.x, ty: t.y,
        d: `M${s.x.toFixed(1)} ${s.y.toFixed(1)} Q${mx.toFixed(1)} ${my.toFixed(1)} ${t.x.toFixed(1)} ${t.y.toFixed(1)}`,
        color: sevColors[inc.severity] || color.dust,
        width: 0.8 + (inc.risk_score / 100) * 2.2,
      };
    })
    .sort((a, b) => (SEV_ORDER[a.inc.severity] - SEV_ORDER[b.inc.severity]) || a.inc.risk_score - b.inc.risk_score);
  comets.forEach((c, i) => { c.delay = 300 + i * 55; });

  // a little dust for depth (seeded, so it doesn't jump on re-render)
  const rnd = seeded(w + h);
  const dust = Array.from({ length: Math.round((w * h) / 9000) }, () => ({ x: rnd() * w, y: rnd() * h, r: rnd() < 0.1 ? 1.3 : 0.7, o: 0.15 + rnd() * 0.35 }));

  const topHost = targets.reduce((m, t) => (t.y < m ? t.y : m), Infinity);
  return {
    redacted, targets, sources, comets, figure, dust,
    srcCaptionX: narrow ? w * 0.06 : w * 0.06,
    hostCaption: { x: cx, y: Math.max(26, (Number.isFinite(topHost) ? topHost : cy) - 34) },
  };
}

function hash(str) {
  let x = 2166136261;
  for (let i = 0; i < str.length; i += 1) { x ^= str.charCodeAt(i); x = Math.imul(x, 16777619); }
  return Math.abs(x);
}
