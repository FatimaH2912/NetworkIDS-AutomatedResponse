'use strict';
/**
 * RULE 2: BRUTE FORCE
 * Count new connections from one source to one login port (SSH = 22) on one target.
 * If it reaches "connection_count" within "window_seconds" -> alert.
 * Settings: config/config.json -> "brute_force".
 */
const { groupBy, addTrigger, slideCount } = require('./common');

function detectBruteForce(rows, config) {
  const cfg = config.brute_force;
  const ignore = new Set(config.ignore_sources || []);
  const logins = new Set(cfg.login_ports);
  const syns = rows.filter((r) => r.isSyn && logins.has(r.dstPort) && !ignore.has(r.src));
  const alerts = [];

  for (const [, list] of groupBy(syns, (r) => r.src + '|' + r.dst + '|' + r.dstPort)) {
    const episodes = [];
    slideCount(list, cfg.window_seconds, cfg.connection_count,
      (left, right) => addTrigger(episodes, list, left, right, cfg.window_seconds));
    for (const ep of episodes) {
      const slice = list.slice(ep.startIdx, ep.endIdx + 1);
      alerts.push({
        src: slice[0].src, dst: slice[0].dst,
        ruleId: 'NET-BRUTEFORCE', rawType: 'brute_force',
        startTime: slice[0].time, endTime: slice[slice.length - 1].time,
        evidence: {
          connection_count: slice.length,
          window_seconds: cfg.window_seconds,
          dstport: slice[0].dstPort,
          protocol: 'TCP',
        },
      });
    }
  }
  return alerts;
}

module.exports = { detectBruteForce };
