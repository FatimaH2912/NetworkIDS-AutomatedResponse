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
};
export function metricValue(k, v) {
  if (Array.isArray(v)) return v.join(', ');
  if (k === 'duration_sec' || k === 'avg_flow_duration_sec') return `${v} s`;
  if (k === 'bytes') return bytes(v);
  if (typeof v === 'number') return num(v);
  return String(v);
}
