const rtf = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });

export function timeAgo(iso) {
  if (!iso) return '—';
  const s = (Date.parse(iso) - Date.now()) / 1000;
  const abs = Math.abs(s);
  if (abs < 60) return rtf.format(Math.round(s), 'second');
  if (abs < 3600) return rtf.format(Math.round(s / 60), 'minute');
  if (abs < 86400) return rtf.format(Math.round(s / 3600), 'hour');
  return rtf.format(Math.round(s / 86400), 'day');
}

export const dateTime = (iso) => (iso ? new Date(iso).toLocaleString('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '—');
export const dateOnly = (iso) => (iso ? new Date(iso).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' }) : '—');
export const hourLabel = (iso) => new Date(iso).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
export const dayLabel = (d) => new Date(`${d}T00:00:00`).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });

export function compact(n) {
  if (n == null) return '—';
  return new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 }).format(n);
}
export const num = (n) => (n == null ? '—' : new Intl.NumberFormat('en').format(n));

export function bytes(n) {
  if (n == null) return '—';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0; let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v < 10 && i ? 1 : 0)} ${u[i]}`;
}

export const pct = (x) => `${Math.round((x || 0) * 100)}%`;

// Human labels for metric keys sent by the pipeline.
export const METRIC_LABELS = {
  distinct_ports: 'Distinct ports', ports_targeted: 'Ports targeted', packet_count: 'Packets', duration_sec: 'Duration',
  affected_hosts: 'Affected hosts', attempts: 'Attempts', failed_logins: 'Failed logins', service: 'Service',
  packets_per_sec: 'Packets / second', bytes: 'Bytes', connections: 'Connections', failed_connections: 'Failed connections',
  avg_flow_duration_sec: 'Avg. flow duration',
  // Names Member 3's analytics uses for the same things.
  packets: 'Packets', failed_auths: 'Failed logins', event_count: 'Events', also_matched: 'Also matched',
};
// "some_key" -> "Some key", for keys the dashboard has no label for.
const humanize = (k) => { const s = String(k).replace(/_/g, ' ').trim(); return s.charAt(0).toUpperCase() + s.slice(1); };
export const metricLabel = (k) => METRIC_LABELS[k] || humanize(k);

export function metricValue(k, v) {
  if (Array.isArray(v)) return v.join(', ');
  if (v && typeof v === 'object') return Object.entries(v).map(([a, b]) => `${humanize(a)} ${b}`).join(', ');
  if (k === 'duration_sec' || k === 'avg_flow_duration_sec') return `${v} s`;
  if (k === 'bytes') return bytes(v);
  if (typeof v === 'number') return num(v);
  return String(v);
}

// Rows for "How the risk score adds up": [key, label, shown value].
// Numbers are points (+10) or multipliers (×0.8); nested groups such as Member 3's `factors`
// become one row each; empty lists and blanks are left out.
const BREAKDOWN_LABELS = { member3_incident_id: 'Analytics incident', band: 'Risk band', correlated: 'Network + Wazuh correlated', sources: 'Detected by' };
export function breakdownRows(b) {
  const rows = [];
  const add = (key, label, v, multiplier) => {
    if (v == null || v === '' || (Array.isArray(v) && !v.length)) return;
    let shown;
    if (typeof v === 'boolean') shown = v ? 'Yes' : 'No';
    else if (Array.isArray(v)) shown = v.join(', ');
    else if (typeof v === 'number') shown = multiplier || /factor|multiplier|weight/.test(key) ? `×${v}` : `${v < 0 ? '−' : '+'}${Math.abs(v)}`;
    else shown = String(v);
    rows.push([key, label, shown]);
  };
  for (const [k, v] of Object.entries(b || {})) {
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      const group = humanize(k).replace(/s$/, '');
      for (const [k2, v2] of Object.entries(v)) add(`${k}.${k2}`, `${group}: ${String(k2).replace(/_/g, ' ')}`, v2, true);
    } else add(k, BREAKDOWN_LABELS[k] || humanize(k), v);
  }
  return rows;
}
