'use strict';
/**
 * RULE 3: HIGH VOLUME / DoS
 * Count ALL packets per second from each source. If it stays above "packets_per_second"
 * for "duration_seconds" seconds in a row -> alert.
 * Settings: config/config.json -> "high_volume".
 * Tip: put the target VM's IP in "ignore_sources", otherwise its replies during a flood look like an attack too.
 */
const { groupBy, mostCommon, protoName } = require('./common');

function detectHighVolume(rows, config) {
  const cfg = config.high_volume;
  const ignore = new Set(config.ignore_sources || []);
  const alerts = [];

  for (const [src, list] of groupBy(rows.filter((r) => !ignore.has(r.src)), (r) => r.src)) {
    const bySecond = groupBy(list, (r) => Math.floor(r.time)); // second -> packets
    const hot = [...bySecond.keys()].filter((s) => bySecond.get(s).length > cfg.packets_per_second).sort((a, b) => a - b);

    let run = []; // consecutive hot seconds
    const flush = () => {
      if (run.length >= cfg.duration_seconds) {
        const pk = run.flatMap((s) => bySecond.get(s));
        alerts.push({
          src, dst: mostCommon(pk.map((r) => r.dst)),
          ruleId: 'NET-DOS', rawType: 'high_volume',
          startTime: pk[0].time, endTime: pk[pk.length - 1].time,
          evidence: {
            packets_per_second: Math.round(pk.length / run.length),
            duration_seconds: run.length,
            packet_count: pk.length,
            protocol: protoName(mostCommon(pk.map((r) => r.proto))),
          },
        });
      }
      run = [];
    };
    for (const s of hot) {
      if (run.length && s !== run[run.length - 1] + 1) flush();
      run.push(s);
    }
    flush();
  }
  return alerts;
}

module.exports = { detectHighVolume };
