import { createElement, useEffect, useLayoutEffect, useRef, useState } from 'react';
import MaskedHeading from './MaskedHeading.jsx';
import { Link } from 'react-router-dom';
import { motion, animate, useInView, useReducedMotion } from 'motion/react';
import { ATTACK_LABELS, STATUS_LABELS, SOURCE_LABELS, wazuhLevelBand } from '@shared/constants.js';
import { timeAgo } from '../lib/format.js';
import { sevOf } from '../theme.js';
import { StarGlyph } from './Sky.jsx';
import { Icon } from './icons.jsx';
const calm = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches || document.documentElement.dataset.still === 'on';

const SEV_LABEL = { LOW: 'Low', MEDIUM: 'Medium', HIGH: 'High', CRITICAL: 'Critical' };

// Severity: a four-point star that grows and warms with the level.
export function Severity({ level }) {
  const sev = level?.toLowerCase();
  return <span className={`sev sev-${sev}`}><StarGlyph sev={sev} />{SEV_LABEL[level] ?? level}</span>;
}

export function Status({ status }) {
  return <span className={`status status-${status?.toLowerCase()}`}>{STATUS_LABELS[status] ?? status}</span>;
}

export const Attack = ({ type }) => <span className="attack">{ATTACK_LABELS[type] ?? type}</span>;
// Which detectors reported an incident or alert: the network sensor, Wazuh, or both.
export function SourceTags({ sources }) {
  if (!sources?.length) return null;
  return (
    <span className="src-tags" aria-label={`Detected by ${sources.map((x) => SOURCE_LABELS[x] ?? x).join(' and ')}`}>
      {sources.map((x) => <span key={x} className={`src-tag src-${x}`}>{SOURCE_LABELS[x] ?? x}</span>)}
    </span>
  );
}

// A Wazuh rule level (0-15), coloured by band: 12+ critical, 10+ high, 7+ medium.
export function WazuhLevel({ level }) {
  if (level == null) return <span className="muted">—</span>;
  return <span className={`wz-level wz-${wazuhLevelBand(level)}`} title={`Wazuh rule level ${level} of 15`}>{level}</span>;
}

export const Ip = ({ children }) => (children ? <span className="mono">{children}</span> : <span className="muted">—</span>);

// Risk 0–100. Small: a fine line with the proposal's bands (30 / 60 / 80) as ticks.
// Large: an arc that sweeps to the score when the incident opens.
export function RiskRuler({ score, size = 'sm' }) {
  const band = sevOf(score);
  if (size === 'lg') return <RiskArc score={score} band={band} />;
  return (
    <span className={`ruler ruler-${band}`} role="img" aria-label={`Risk score ${score} of 100`}>
      <b className="ruler-num">{score}</b>
      <span className="ruler-track">
        <span className="ruler-fill" style={{ '--v': score }} />
        <i style={{ left: '30%' }} /><i style={{ left: '60%' }} /><i style={{ left: '80%' }} />
      </span>
    </span>
  );
}

function RiskArc({ score, band }) {
  const r = 52;
  const len = Math.PI * 1.5 * r; // a 270° arc
  return (
    <span className={`arc arc-${band}`} role="img" aria-label={`Risk score ${score} of 100`}>
      <svg viewBox="-64 -64 128 128" width="148" height="148" aria-hidden="true">
        <circle className="arc-track" r={r} strokeDasharray={`${len} 999`} transform="rotate(135)" />
        <motion.circle className="arc-fill" r={r} transform="rotate(135)"
          initial={{ strokeDasharray: `0 999` }} animate={{ strokeDasharray: `${(len * score) / 100} 999` }}
          transition={{ duration: 1.2, ease: [0.22, 1, 0.36, 1], delay: 0.15 }} />
      </svg>
      <b>{score}</b>
      <small>risk</small>
    </span>
  );
}

// An incident row in the board's lanes: star, code, attack, path, risk.
export function Strip({ inc, compact = false, fresh = false }) {
  const sev = inc.severity?.toLowerCase();
  const body = (
    <>
      <span className="strip-star"><StarGlyph sev={sev} size={18} /></span>
      <span className="strip-main">
        <span className="strip-top">
          <b className="strip-attack"><Attack type={inc.attack_type} /></b>
          <span className="strip-code">{inc.code}</span>
        </span>
        <span className="strip-mid">
          {inc.redacted ? <span className="muted">Addresses hidden for your role</span> : <><Ip>{inc.source_ip}</Ip><Icon name="arrow" size={13} /><Ip>{inc.destination_ip}</Ip>{inc.destination_port != null && <span className="mono muted">:{inc.destination_port}</span>}</>}
        </span>
        {!compact && <span className="strip-bot"><Severity level={inc.severity} /><span>{timeAgo(inc.detected_at)}</span></span>}
      </span>
      <span className="strip-risk" aria-label={`Risk ${inc.risk_score}`}>{inc.risk_score}</span>
    </>
  );
  const props = { className: `strip${fresh ? ' strip-fresh' : ''}`, to: `/incidents/${inc.id}`, 'data-sev': sev };
  if (!fresh) return <Link {...props}>{body}</Link>;
  return (
    <MotionLink {...props} initial={{ opacity: 0, y: -14 }} animate={{ opacity: 1, y: 0 }} transition={{ type: 'spring', stiffness: 320, damping: 28 }}>
      {body}
    </MotionLink>
  );
}
const MotionLink = motion.create(Link);

export function Loading({ label = 'Loading' }) {
  return <div className="loading" role="status"><span className="loading-stars" aria-hidden="true"><i /><i /><i /></span>{label}…</div>;
}

export function ErrorNote({ error, onRetry }) {
  if (!error) return null;
  return (
    <div className="note note-error" role="alert">
      <span>{error.status === 403 ? 'Your role doesn’t have access to this. Ask an administrator if you need it.' : error.message}</span>
      {onRetry && <button className="btn btn-quiet" onClick={() => onRetry()}>Try again</button>}
    </div>
  );
}

// Nothing here: a patch of clear sky.
export function Empty({ children }) {
  return (
    <div className="empty">
      <svg className="empty-mark" viewBox="0 0 80 40" width="80" height="40" aria-hidden="true">
        <path d="M6 30 L24 12 L44 22 L62 8 L74 26" />
        <circle cx="6" cy="30" r="1.6" /><circle cx="24" cy="12" r="2" /><circle cx="44" cy="22" r="1.4" /><circle cx="62" cy="8" r="2.2" /><circle cx="74" cy="26" r="1.5" />
      </svg>
      <p>{children}</p>
    </div>
  );
}

// A table box that, under 760px, turns each row into a card. It copies every column
// heading onto its cells as data-label, so the CSS can print the label beside the value.
export function TableWrap({ children, stack = true }) {
  const ref = useRef(null);
  useLayoutEffect(() => {
    const t = ref.current?.querySelector('table');
    if (!t || !stack) return;
    const heads = [...t.querySelectorAll('thead th')].map((th) => th.textContent.trim());
    t.querySelectorAll('tbody tr').forEach((tr) => [...tr.children].forEach((td, i) => { if (heads[i]) td.setAttribute('data-label', heads[i]); }));
  });
  return <div ref={ref} className={`table-wrap ${stack ? 'table-stack' : ''}`}>{children}</div>;
}

export function Pager({ page, pages, total, onPage, noun = 'items' }) {
  if (!total) return null;
  return (
    <div className="pager">
      <span className="muted">{total} {noun}</span>
      <button className="btn btn-quiet" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
      <span>Page {page} of {pages}</span>
      <button className="btn btn-quiet" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
    </div>
  );
}

// Page header: a serif title, one line of context, and the page's controls on the right.
export function PageHead({ title, children, sub, masked = false }) {
  return (
    <header className={`page-head ${masked ? 'page-head-masked' : ''}`}>
      <div className="ph-title">
        {masked
          ? <MaskedHeading tag="h1" text={title} align="left" reveal={calm() ? 'none' : 'rise'} duration={1.25} stagger={0.14} delay={0.1}
              textScale={0.092} weight={700} tracking={-0.022} lineHeight={1.04} fillScale={1.3} parallax={18} drift={22}
              outline outlineColor="rgba(233, 236, 247, .22)" outlineWidth={0.7} />
          : <h1>{title}</h1>}
        {sub && <p className="sub">{sub}</p>}
      </div>
      {children && <div className="page-actions">{children}</div>}
    </header>
  );
}

// Sections render in place. (Kept as a component so pages don't need to change.)
export function Reveal({ as = 'section', delay, children, ...rest }) {
  return createElement(as, rest, children);
}

// A number that counts up the first time it is seen. "3.6M" keeps its suffix.
export function CountUp({ value }) {
  const ref = useRef(null);
  const seen = useInView(ref, { once: true });
  const reduce = useReducedMotion();
  const m = String(value).match(/^(-?\d+(?:\.\d+)?)(.*)$/);
  const target = m ? parseFloat(m[1]) : null;
  const decimals = m && m[1].includes('.') ? m[1].split('.')[1].length : 0;
  const [shown, setShown] = useState(target == null || reduce ? value : `0${m[2]}`);
  useEffect(() => {
    if (target == null || reduce) { setShown(value); return undefined; }
    if (!seen) return undefined;
    const c = animate(0, target, { duration: 0.9, ease: [0.22, 1, 0.36, 1], onUpdate: (v) => setShown(`${v.toFixed(decimals)}${m[2]}`) });
    return () => c.stop();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [seen, value, reduce]);
  return <span ref={ref}><span className="sr-only">{value}</span><span aria-hidden="true">{shown}</span></span>;
}

export function Field({ label, children, hint }) {
  return (
    <label className="field">
      <span className="field-label">{label}</span>
      {children}
      {hint && <span className="field-hint">{hint}</span>}
    </label>
  );
}
