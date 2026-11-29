// Constellation — the one place the design tokens live.
// The monitored network is drawn as a night sky: protected hosts are the stars of one constellation,
// attack sources sit on the edge of the sky, and every open incident is a comet between them.
// applyTheme() writes every token below onto :root as a CSS custom property
// (--c-*, --s-*, --t-*, --f-*, --r-*, --d-*), so styles.css and the Recharts charts share values.

export const color = {
  // the sky, from deepest to raised
  abyss: '#0C1129',
  night: '#141B3A',        // page ground
  night2: '#1B2350',       // raised: panels, rails
  night3: '#232C60',       // wells: inputs, table heads
  line: '#2C3770',         // hairlines
  line2: '#3E4A8A',        // control borders, stronger rules
  // text
  star: '#E9ECF7',         // primary text, 14.3:1 on night
  mist: '#AEB6DA',         // secondary text, 8.4:1 on night
  dim: '#8C95C4',          // tertiary text, 5.8:1 on night
  // accents
  coral: '#FF7A6B',        // comets, attacks, critical
  amber: '#FFB45E',        // high
  gold: '#F4D774',         // medium, investigating
  teal: '#5ED6C1',         // protected hosts, resolved, safe
  violet: '#8C7BD9',       // focus, traffic charts
  lilac: '#A898F0',        // violet for text
  ice: '#7FB8FF',          // network sensor, contained
  dust: '#8F9BC4',         // low severity
};

export const space = { 1: '4px', 2: '8px', 3: '12px', 4: '16px', 5: '24px', 6: '32px', 7: '48px', 8: '72px', 9: '112px' };

// Cardo (display serif), Fira Sans (interface), Anonymous Pro (addresses and codes)
export const type = {
  xs: '0.75rem', sm: '0.8125rem', base: '0.9375rem', md: '1.0625rem', lg: '1.3125rem', xl: '1.75rem',
  '2xl': 'clamp(2.25rem, 3.4vw, 3rem)',
  '3xl': 'clamp(2.75rem, 5vw, 4.25rem)',
};

export const font = {
  display: "'Cardo', 'Iowan Old Style', 'Palatino Linotype', Georgia, serif",
  text: "'Fira Sans', ui-sans-serif, system-ui, sans-serif",
  mono: "'Anonymous Pro', ui-monospace, SFMono-Regular, Menlo, monospace",
};

export const radius = { s: '8px', m: '12px', l: '18px', pill: '999px' };

export const duration = { fast: '140ms', base: '240ms', slow: '700ms' };

export const sevColors = { LOW: color.dust, MEDIUM: color.gold, HIGH: color.amber, CRITICAL: color.coral };
export const attackColors = { PORT_SCAN: color.ice, BRUTE_FORCE: color.coral, DOS: color.gold, SUSPICIOUS: color.lilac };

// Recharts needs real values, not CSS variables
export const chart = {
  grid: color.line,
  tick: { fontSize: 12, fill: color.mist, fontFamily: "'Fira Sans', sans-serif" },
  tooltip: { background: color.night3, border: `1px solid ${color.line2}`, borderRadius: 12, color: color.star, fontSize: 13, fontFamily: "'Fira Sans', sans-serif", boxShadow: '0 18px 40px -18px rgba(5, 8, 25, .9)' },
  tooltipLabel: { color: color.mist, marginBottom: 4 },
  tooltipItem: { color: color.star },
  cursor: { fill: 'rgba(168, 152, 240, 0.08)' },
};

export const sevOf = (score) => (score >= 81 ? 'critical' : score >= 61 ? 'high' : score >= 31 ? 'medium' : 'low');

const kebab = (k) => k.replace(/([a-z])([A-Z0-9])/g, '$1-$2').toLowerCase();

export function applyTheme(root = document.documentElement) {
  const set = (prefix, obj) => Object.entries(obj).forEach(([k, v]) => root.style.setProperty(`--${prefix}-${kebab(k)}`, v));
  set('c', color); set('s', space); set('f', font); set('t', type); set('r', radius); set('d', duration);
}
