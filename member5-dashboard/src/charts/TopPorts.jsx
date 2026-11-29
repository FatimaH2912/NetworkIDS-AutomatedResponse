import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { chart, color } from '../theme.js';

export const PORT_NAMES = { 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 135: 'RPC', 139: 'NetBIOS', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 993: 'IMAPS', 1433: 'MSSQL', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC', 8080: 'HTTP alt', 8443: 'HTTPS alt' };

// Horizontal bars of the most targeted ports. `data` is analytics().top_ports.
export default function TopPorts({ data }) {
  return (
    <ResponsiveContainer width="100%" height={Math.max(160, data.length * 28)}>
      <BarChart data={data.map((p) => ({ ...p, name: `${p.port}${PORT_NAMES[p.port] ? ` ${PORT_NAMES[p.port]}` : ''}` }))} layout="vertical" margin={{ top: 0, right: 16, bottom: 0, left: 8 }}>
        <XAxis type="number" allowDecimals={false} tick={chart.tick} stroke={chart.grid} />
        <defs><linearGradient id="an-ports" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stopColor={color.violet} /><stop offset="1" stopColor={color.lilac} /></linearGradient></defs>
        <YAxis type="category" dataKey="name" width={110} tick={chart.tick} stroke={chart.grid} />
        <Tooltip contentStyle={chart.tooltip} labelStyle={chart.tooltipLabel} itemStyle={chart.tooltipItem} cursor={chart.cursor} formatter={(v) => [v, 'Incidents']} />
        <Bar dataKey="count" fill="url(#an-ports)" barSize={12} radius={[0, 6, 6, 0]} isAnimationActive={false} />
      </BarChart>
    </ResponsiveContainer>
  );
}
