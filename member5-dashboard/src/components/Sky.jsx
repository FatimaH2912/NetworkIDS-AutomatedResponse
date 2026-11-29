import { useEffect, useMemo, useState } from 'react';
import { Icon } from './icons.jsx';

// A small seeded random generator, so the sky is the same on every visit.
export function seeded(seed = 1) {
  let s = seed >>> 0;
  return () => { s = (s + 0x6D2B79F5) >>> 0; let t = s; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}

// The page's ground: a still night sky. A handful of stars twinkle; the rest hold still.
export function Starfield({ count = 150, seed = 7 }) {
  const stars = useMemo(() => {
    const rnd = seeded(seed);
    return Array.from({ length: count }, (_, i) => ({
      x: rnd() * 100, y: rnd() * 100,
      r: rnd() < 0.08 ? 1.6 : rnd() < 0.35 ? 1.1 : 0.7,
      o: 0.25 + rnd() * 0.55,
      tw: i % 9 === 0, d: (rnd() * 6).toFixed(2),
    }));
  }, [count, seed]);
  return (
    <div className="sky" aria-hidden="true">
      <i className="nebula nebula-a" /><i className="nebula nebula-b" />
      <svg className="sky-stars" width="100%" height="100%" preserveAspectRatio="none">
        {stars.map((s, i) => (
          <circle key={i} cx={`${s.x}%`} cy={`${s.y}%`} r={s.r} fill="#E9ECF7" opacity={s.o}
            className={s.tw ? 'twinkle' : undefined} style={s.tw ? { animationDelay: `${s.d}s` } : undefined} />
        ))}
      </svg>
    </div>
  );
}

// Pause every looping animation (twinkle, comets in flight). Remembered per browser.
const STILL_KEY = 'ids.still';
export function initStill() {
  try { if (localStorage.getItem(STILL_KEY) === '1') document.documentElement.dataset.still = 'on'; } catch { /* private mode */ }
}
export function MotionToggle() {
  const [still, setStill] = useState(() => document.documentElement.dataset.still === 'on');
  useEffect(() => {
    document.documentElement.dataset.still = still ? 'on' : 'off';
    try { localStorage.setItem(STILL_KEY, still ? '1' : '0'); } catch { /* private mode */ }
  }, [still]);
  return (
    <button type="button" className="btn btn-quiet btn-icon motion-toggle" aria-pressed={still} aria-label={still ? 'Resume background motion' : 'Pause background motion'} title={still ? 'Resume motion' : 'Pause motion'} onClick={() => setStill(!still)}>
      <Icon name={still ? 'play' : 'pause'} size={16} />
    </button>
  );
}

// The brand mark: a four-star constellation with one comet star.
export function Mark({ size = 28 }) {
  return (
    <svg className="mark" viewBox="0 0 32 32" width={size} height={size} aria-hidden="true">
      <path className="mark-lines" d="M7 22 L13 9 L25 14 L19 25 Z" />
      <circle cx="7" cy="22" r="1.8" fill="var(--c-star)" />
      <circle cx="13" cy="9" r="2.2" fill="var(--c-teal)" />
      <circle cx="19" cy="25" r="1.6" fill="var(--c-star)" />
      <path className="mark-comet" d="M25 9.5 L26.2 12.8 L29.5 14 L26.2 15.2 L25 18.5 L23.8 15.2 L20.5 14 L23.8 12.8 Z" />
    </svg>
  );
}

// A four-point star, used for severity everywhere (bigger and warmer = more severe).
const STAR_SIZE = { low: 9, medium: 11, high: 13, critical: 15 };
export function StarGlyph({ sev = 'low', size }) {
  const s = size ?? STAR_SIZE[sev] ?? 10;
  return (
    <svg className={`star-glyph sg-${sev}`} viewBox="-10 -10 20 20" width={s} height={s} aria-hidden="true">
      <path d="M0 -10 L2.2 -2.2 L10 0 L2.2 2.2 L0 10 L-2.2 2.2 L-10 0 L-2.2 -2.2 Z" />
    </svg>
  );
}
