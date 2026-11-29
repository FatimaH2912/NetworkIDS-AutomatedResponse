import { useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../lib/auth.jsx';
import { api, DATA_MODE } from '../services/client.js';
import { ROLE_LABELS, ATTACK_LABELS } from '@shared/constants.js';
import { notifyDataChanged } from '../lib/events.js';
import { Icon } from './icons.jsx';
import { Starfield, MotionToggle, Mark } from './Sky.jsx';
import { motion } from 'motion/react';
import { StarGlyph } from './Sky.jsx';
import CommandBar, { CommandButton } from './CommandBar.jsx';

// After the sign-in warp, the dashboard eases in out of it (set by the sign-in page).
const ARRIVE_KEY = 'ids.arrive';
function takeArrival() {
  try {
    const v = sessionStorage.getItem(ARRIVE_KEY) === '1';
    sessionStorage.removeItem(ARRIVE_KEY);
    const calm = window.matchMedia('(prefers-reduced-motion: reduce)').matches || document.documentElement.dataset.still === 'on';
    return v && !calm;
  } catch { return false; }
}

// The glass edge light: panels catch a soft highlight where the pointer is.
const LIT = '.panel, .strip, .filters, .table-wrap, .ov-sky, .rule, .cmd-open';
function useGlint() {
  useEffect(() => {
    let raf = 0; let ev = null; let lastEl = null;
    const paint = () => {
      raf = 0;
      const el = ev.target instanceof Element ? ev.target.closest(LIT) : null;
      if (lastEl && lastEl !== el) lastEl.classList.remove('is-lit');
      lastEl = el;
      if (!el) return;
      const r = el.getBoundingClientRect();
      el.style.setProperty('--mx', `${ev.clientX - r.left}px`);
      el.style.setProperty('--my', `${ev.clientY - r.top}px`);
      el.classList.add('is-lit');
    };
    const onMove = (e) => { if (e.pointerType === 'touch') return; ev = e; if (!raf) raf = requestAnimationFrame(paint); };
    const onLeave = () => { lastEl?.classList.remove('is-lit'); lastEl = null; };
    document.addEventListener('pointermove', onMove, { passive: true });
    document.documentElement.addEventListener('pointerleave', onLeave);
    return () => { cancelAnimationFrame(raf); document.removeEventListener('pointermove', onMove); document.documentElement.removeEventListener('pointerleave', onLeave); };
  }, []);
}

const NAV = [
  { to: '/', label: 'Overview', icon: 'board', perm: 'dashboard:view', end: true },
  { to: '/incidents', label: 'Incidents', icon: 'siren', perm: 'incidents:view' },
  { to: '/analytics', label: 'Attack analytics', icon: 'chart', perm: 'stats:view' },
  { to: '/wazuh', label: 'Wazuh', icon: 'server', perm: 'wazuh:view' },
  { to: '/response', label: 'Response', icon: 'shield', perm: 'responses:view' },
  { to: '/reports', label: 'Reports', icon: 'report', perm: 'reports:generate' },
  { group: 'Administration' },
  { to: '/rules', label: 'Detection rules', icon: 'sliders', perm: 'rules:view' },
  { to: '/users', label: 'Users and roles', icon: 'users', perm: 'users:manage' },
  { to: '/audit', label: 'Audit log', icon: 'log', perm: 'audit:view' },
];

export default function Layout() {
  const { user, logout, can } = useAuth();
  const nav = useNavigate();
  const [open, setOpen] = useState(false);
  const [arriving, setArriving] = useState(takeArrival);
  useEffect(() => { if (!arriving) return undefined; const t = setTimeout(() => setArriving(false), 1800); return () => clearTimeout(t); }, [arriving]);
  useGlint();
  const items = NAV.filter((n) => n.group || can(n.perm));
  // drop a group heading with no visible items after it
  const visible = items.filter((n, i) => !n.group || (items[i + 1] && !items[i + 1].group));

  const loc = useLocation();
  // Close the phone menu with Escape, and stop the page behind it from scrolling.
  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('keydown', onKey);
    document.body.classList.add('menu-open');
    return () => { document.removeEventListener('keydown', onKey); document.body.classList.remove('menu-open'); };
  }, [open]);

  return (
    <div className={`shell ${arriving ? 'is-arriving' : ''}`}>
      <Starfield />
      <a className="skip" href="#main">Skip to content</a>
      <aside id="side" className={`side ${open ? 'side-open' : ''}`}>
        <div className="brand">
          <Mark />
          <span><b>Hybrid IDS</b><small>Detection and response</small></span>
          <button className="btn btn-icon side-close" aria-label="Close menu" onClick={() => setOpen(false)}><Icon name="close" /></button>
        </div>
        <nav aria-label="Main">
          {visible.map((n) => n.group
            ? <div key={n.group} className="nav-group">{n.group}</div>
            : <NavLink key={n.to} to={n.to} end={n.end} onClick={() => setOpen(false)}><Icon name={n.icon} /><span>{n.label}</span><StarGlyph size={10} /></NavLink>)}
        </nav>
        <div className="side-foot">
          <div className="who">
            <span className="avatar" aria-hidden="true">{initials(user.name)}</span>
            <span><b>{user.name}</b><span>{ROLE_LABELS[user.role]}</span></span>
          </div>
          <button className="btn btn-quiet btn-block" onClick={async () => { await logout(); nav('/login'); }}><Icon name="logout" />Sign out</button>
        </div>
      </aside>
      <div className="main-col">
        <div className="topbar">
          <button className="btn btn-icon menu-btn" aria-expanded={open} aria-controls="side" aria-label={open ? 'Close menu' : 'Open menu'} onClick={() => setOpen(!open)}><Icon name="menu" /></button>
          <span className="topbar-brand"><Mark /><b>Hybrid IDS</b></span>
          {DATA_MODE === 'demo' && <span className="demo-flag" title="Running in the browser with demo data. Changes reset when you reload."><i aria-hidden="true" />Demo data</span>}
          <CommandButton />
          {DATA_MODE === 'demo' && can('incidents:update') && <Simulate />}
          <MotionToggle />
        </div>
        <CommandBar pages={visible.filter((n) => !n.group)} />
        <main id="main" tabIndex={-1}>
          <motion.div key={loc.pathname} className="page" initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.35, ease: 'easeOut' }}>
            <Outlet />
          </motion.div>
        </main>
      </div>
    </div>
  );
}

const initials = (name = '') => name.split(/\s+/).filter(Boolean).slice(0, 2).map((w) => w[0].toUpperCase()).join('');

export { Mark };

// Demo-only stand-in for the detection pipeline (Members 1-3).
function Simulate() {
  const [kind, setKind] = useState('PORT_SCAN');
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const nav = useNavigate();
  async function go() {
    setBusy(true);
    try {
      const r = await api.simulate(kind);
      const resp = r.auto_response?.action === 'BLOCK_IP' ? 'Source blocked automatically.' : r.auto_response?.action === 'MARK_SUSPICIOUS' ? 'Source marked suspicious.' : 'No automatic response.';
      setMsg({ text: `${r.incident.code} created, risk ${r.incident.risk_score}. ${resp}`, id: r.incident.id });
      notifyDataChanged();
    } catch (e) {
      setMsg({ text: e.message });
    } finally { setBusy(false); }
  }
  return (
    <div className="simulate">
      <label className="sr-only" htmlFor="sim-kind">Attack to simulate</label>
      <select id="sim-kind" value={kind} onChange={(e) => setKind(e.target.value)}>
        {Object.entries(ATTACK_LABELS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
      </select>
      <button className="btn btn-primary" disabled={busy} onClick={go}><Icon name="zap" size={16} />{busy ? 'Detecting…' : 'Simulate detection'}</button>
      {msg && (
        <div className="toast" role="status">
          <span>{msg.text}</span>
          {msg.id && <button className="btn btn-quiet" onClick={() => { nav(`/incidents/${msg.id}`); setMsg(null); }}>Open incident</button>}
          <button className="btn btn-quiet btn-icon" aria-label="Dismiss" onClick={() => setMsg(null)}><Icon name="close" size={16} /></button>
        </div>
      )}
    </div>
  );
}
