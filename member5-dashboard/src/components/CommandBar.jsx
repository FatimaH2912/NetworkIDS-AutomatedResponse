import { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useNavigate } from 'react-router-dom';
import { AnimatePresence, motion } from 'motion/react';
import { api } from '../services/client.js';
import { useAuth } from '../lib/auth.jsx';
import { ATTACK_LABELS } from '@shared/constants.js';
import { Icon } from './icons.jsx';
import { StarGlyph } from './Sky.jsx';

const EASE = [0.22, 1, 0.36, 1];
const IP_RE = /^\d{1,3}(\.\d{1,3}){1,3}$/;
const mac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);
export const SHORTCUT = mac ? '⌘K' : 'Ctrl K';

// One place to jump anywhere: pages, incidents (by code, IP, attack or rule) and quick actions.
// Opens with Cmd/Ctrl+K or the search button in the top bar.
export default function CommandBar({ pages }) {
  const [open, setOpen] = useState(false);

  useEffect(() => {
    const onKey = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setOpen((o) => !o); }
    };
    const onOpen = () => setOpen(true);
    document.addEventListener('keydown', onKey);
    window.addEventListener('ids:command', onOpen);
    return () => { document.removeEventListener('keydown', onKey); window.removeEventListener('ids:command', onOpen); };
  }, []);

  return createPortal(
    <AnimatePresence>{open && <Palette pages={pages} onClose={() => setOpen(false)} />}</AnimatePresence>,
    document.body,
  );
}

export function CommandButton() {
  return (
    <button type="button" className="cmd-open" onClick={() => window.dispatchEvent(new Event('ids:command'))} aria-label={`Search and jump (${SHORTCUT})`}>
      <Icon name="search" size={15} /><span>Search</span><kbd>{SHORTCUT}</kbd>
    </button>
  );
}

function Palette({ pages, onClose }) {
  const nav = useNavigate();
  const { can, logout } = useAuth();
  const [q, setQ] = useState('');
  const [found, setFound] = useState({ items: [], loading: false });
  const [active, setActive] = useState(0);
  const input = useRef(null);
  const list = useRef(null);
  const back = useRef(document.activeElement);
  const canSearch = can('incidents:view');

  // Return focus to whatever opened the palette.
  useEffect(() => { input.current?.focus(); const el = back.current; return () => el?.focus?.(); }, []);

  // Incident search, debounced.
  useEffect(() => {
    const term = q.trim();
    if (!canSearch || term.length < 2) { setFound({ items: [], loading: false }); return undefined; }
    setFound((f) => ({ ...f, loading: true }));
    let live = true;
    const t = setTimeout(async () => {
      const attack = Object.entries(ATTACK_LABELS).find(([, v]) => v.toLowerCase().includes(term.toLowerCase()))?.[0];
      try {
        const res = await api.incidents(attack ? { attack_type: attack, limit: 6, sort: 'risk_score' } : { search: term, limit: 6, sort: 'risk_score' });
        if (live) setFound({ items: res.items || [], loading: false });
      } catch { if (live) setFound({ items: [], loading: false }); }
    }, 160);
    return () => { live = false; clearTimeout(t); };
  }, [q, canSearch]);

  const go = (to) => { onClose(); nav(to); };
  const term = q.trim().toLowerCase();

  const groups = useMemo(() => {
    const match = (s) => !term || s.toLowerCase().includes(term);
    const out = [];
    const pageItems = pages.filter((p) => match(p.label)).map((p) => ({ key: `p${p.to}`, icon: p.icon, label: p.label, hint: 'Page', run: () => go(p.to) }));
    if (pageItems.length) out.push({ title: 'Go to', items: pageItems });

    if (canSearch && term.length >= 2) {
      const inc = found.items.map((i) => ({
        key: `i${i.id}`, star: i.severity?.toLowerCase(), label: ATTACK_LABELS[i.attack_type] || i.attack_type,
        detail: i.source_ip ? `${i.code}   ${i.source_ip} → ${i.destination_ip}` : i.code, hint: `Risk ${i.risk_score}`, run: () => go(`/incidents/${i.id}`),
      }));
      if (IP_RE.test(term)) inc.push({ key: 'ip', icon: 'siren', label: `All incidents mentioning ${q.trim()}`, hint: 'Search', run: () => go(`/incidents?search=${encodeURIComponent(q.trim())}`) });
      out.push({ title: 'Incidents', items: inc, loading: found.loading, empty: !found.loading && !inc.length ? `No incidents match “${q.trim()}”.` : null });
    }

    const actions = [
      can('incidents:view') && { key: 'a-risk', icon: 'siren', label: 'Show the riskiest open incidents', run: () => go('/incidents?sort=risk_score&open=true') },
      can('responses:view') && { key: 'a-block', icon: 'shield', label: 'See blocked IP addresses', run: () => go('/response') },
      can('reports:generate') && { key: 'a-report', icon: 'report', label: 'Build an incident report', run: () => go('/reports') },
      { key: 'a-out', icon: 'logout', label: 'Sign out', run: async () => { onClose(); await logout(); nav('/login'); } },
    ].filter(Boolean).filter((a) => match(a.label));
    if (actions.length) out.push({ title: 'Actions', items: actions });
    return out;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [term, found, pages, canSearch]);

  const flat = groups.flatMap((g) => g.items);
  useEffect(() => { setActive(0); }, [term]);
  useEffect(() => {
    list.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: 'nearest' });
  }, [active]);

  function onKeyDown(e) {
    if (e.key === 'Escape') { e.preventDefault(); onClose(); }
    else if (e.key === 'ArrowDown') { e.preventDefault(); setActive((a) => Math.min(flat.length - 1, a + 1)); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setActive((a) => Math.max(0, a - 1)); }
    else if (e.key === 'Enter') { e.preventDefault(); flat[active]?.run(); }
    else if (e.key === 'Tab') e.preventDefault(); // keep focus in the dialog
  }

  let n = -1;
  return (
    <motion.div className="cmd-scrim" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}
      initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.2 }}>
      <motion.div className="cmd glass" role="dialog" aria-modal="true" aria-label="Search and jump" onKeyDown={onKeyDown}
        initial={{ opacity: 0, y: -12, scale: 0.98, filter: 'blur(8px)' }} animate={{ opacity: 1, y: 0, scale: 1, filter: 'blur(0px)' }}
        exit={{ opacity: 0, y: -8, scale: 0.98, filter: 'blur(6px)', transition: { duration: 0.15 } }} transition={{ duration: 0.35, ease: EASE }}>
        <div className="cmd-field">
          <Icon name="search" size={18} />
          <input ref={input} value={q} onChange={(e) => setQ(e.target.value)} role="combobox" aria-expanded="true" aria-controls="cmd-list"
            aria-activedescendant={flat[active] ? `cmd-${flat[active].key}` : undefined} aria-autocomplete="list"
            placeholder={canSearch ? 'Jump to a page, or find an incident by code, IP or attack' : 'Jump to a page'} />
          <kbd>Esc</kbd>
        </div>
        <div ref={list} id="cmd-list" className="cmd-list" role="listbox">
          {groups.map((g) => (
            <div key={g.title} className="cmd-group" role="group" aria-label={g.title}>
              <p className="cmd-title">{g.title}{g.loading && <span className="cmd-spin" aria-hidden="true" />}</p>
              {g.empty && <p className="cmd-empty">{g.empty}</p>}
              {g.items.map((it) => {
                n += 1;
                const idx = n;
                return (
                  <div key={it.key} id={`cmd-${it.key}`} role="option" aria-selected={idx === active}
                    className={`cmd-item ${idx === active ? 'is-active' : ''}`} onMouseMove={() => setActive(idx)} onClick={() => it.run()}>
                    <span className="cmd-ic">{it.star ? <StarGlyph sev={it.star} size={12} /> : <Icon name={it.icon} size={16} />}</span>
                    <span className="cmd-label"><b>{it.label}</b>{it.detail && <span className="mono">{it.detail}</span>}</span>
                    {it.hint && <span className="cmd-hint">{it.hint}</span>}
                  </div>
                );
              })}
            </div>
          ))}
          {!flat.length && !groups.some((g) => g.empty || g.loading) && <p className="cmd-empty">Nothing matches “{q.trim()}”.</p>}
        </div>
        <p className="cmd-foot"><span><kbd>↑</kbd><kbd>↓</kbd> to move</span><span><kbd>Enter</kbd> to open</span></p>
      </motion.div>
    </motion.div>
  );
}
