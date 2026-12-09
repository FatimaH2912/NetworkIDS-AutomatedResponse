import { describe, it, expect } from 'vitest';
import { breakdownRows, metricLabel, metricValue } from '../src/lib/format.js';

describe('incident detail formatting', () => {
  it("lays out Member 3's score breakdown without [object Object]", () => {
    const rows = breakdownRows({
      member3_incident_id: 'INC-192.168.56.32-1', band: 'Critical', factors: { type: 0.8, volume: 1 },
      bonus: 10, correlated: true, sources: ['network', 'wazuh'], also_matched: [],
    });
    const shown = Object.fromEntries(rows.map(([, label, v]) => [label, v]));
    expect(shown).toEqual({
      'Analytics incident': 'INC-192.168.56.32-1', 'Risk band': 'Critical', 'Factor: type': '×0.8', 'Factor: volume': '×1',
      Bonus: '+10', 'Network + Wazuh correlated': 'Yes', 'Detected by': 'network, wazuh',
    });
    expect(rows.some(([, , v]) => v.includes('[object'))).toBe(false);
  });
  it('keeps the backend breakdown as points', () => {
    expect(breakdownRows({ base: 40, volume: 25, false_positive_penalty: -5 }).map((r) => r[2])).toEqual(['+40', '+25', '−5']);
  });
  it("labels Member 3's metric names", () => {
    expect(metricLabel('failed_auths')).toBe('Failed logins');
    expect(metricLabel('some_new_metric')).toBe('Some new metric');
    expect(metricValue('x', { a: 1 })).toBe('A 1');
  });
});
