'use strict';
/**
 * RULE 1: PORT SCAN
 * For each source IP, count how many DIFFERENT destination ports it tried to open
 * (new-connection packets only) inside a sliding time window.
 * If the count reaches "distinct_ports" within "window_seconds" -> alert.
 * Settings come from config/config.json -> "port_scan".
 */
const { groupBy, mostCommon, addTrigger } = require('./common');

function detectPortScan(rows, config) {
  const cfg = config.port_scan;
  const ignore = new Set(config.ignore_sources || []);
  const syns = rows.filter((r) => r.isSyn && r.dstPort !== null && !ignore.has(r.src));
  const alerts = [];

  for (const [src, list] of groupBy(syns, (r) => r.src)) {
    const counts = new Map(); // port -> how many times it appears inside the window
    const episodes = [];
    let left = 0;
    for (let right = 0; right < list.length; right++) {
      counts.set(list[right].dstPort, (counts.get(list[right].dstPort) || 0) + 1);
      while (list[right].time - list[left].time > cfg.window_seconds) { // drop packets that left the window
        const p = list[left].dstPort;
        const c = counts.get(p) - 1;
        if (c === 0) counts.delete(p); else counts.set(p, c);
        left++;
      }
      if (counts.size >= cfg.distinct_ports) addTrigger(episodes, list, left, right, cfg.window_seconds);
    }
    for (const ep of episodes) {
      const slice = list.slice(ep.startIdx, ep.endIdx + 1);
      alerts.push({
        src, dst: mostCommon(slice.map((r) => r.dst)),
        ruleId: 'NET-PORTSCAN', rawType: 'port_scan',
        startTime: slice[0].time, endTime: slice[slice.length - 1].time,
        evidence: {
          distinct_ports: new Set(slice.map((r) => r.dstPort)).size,
          window_seconds: cfg.window_seconds,
          packet_count: slice.length,
          protocol: 'TCP',
        },
      });
    }
  }
  return alerts;
}

module.exports = { detectPortScan };
