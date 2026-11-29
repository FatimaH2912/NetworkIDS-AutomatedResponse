import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis, Legend } from 'recharts';
import { attackColors, chart, color } from '../theme.js';
import { dayLabel } from '../lib/format.js';
import { ATTACK_LABELS } from '@shared/constants.js';

// Incidents per day, stacked by attack type. `data` is analytics().over_time.
export default function AttacksOverTime({ data, height = 260 }) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -16 }}>
        <CartesianGrid vertical={false} stroke={chart.grid} />
        <XAxis dataKey="date" tickFormatter={dayLabel} tick={chart.tick} stroke={chart.grid} interval="preserveStartEnd" minTickGap={28} />
        <YAxis allowDecimals={false} tick={chart.tick} stroke={chart.grid} />
        <Tooltip contentStyle={chart.tooltip} labelStyle={chart.tooltipLabel} itemStyle={chart.tooltipItem} cursor={chart.cursor} labelFormatter={dayLabel} formatter={(v, k) => [v, ATTACK_LABELS[k]]} />
        <Legend formatter={(k) => <span style={{ color: color.mist }}>{ATTACK_LABELS[k]}</span>} iconType="circle" iconSize={8} wrapperStyle={{ fontSize: 13, paddingTop: 8 }} />
        {Object.keys(ATTACK_LABELS).map((k) => <Bar key={k} dataKey={k} stackId="a" fill={attackColors[k]} isAnimationActive={false} maxBarSize={28} />)}
      </BarChart>
    </ResponsiveContainer>
  );
}
