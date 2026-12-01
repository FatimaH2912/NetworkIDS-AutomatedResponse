'use strict';
/**
 * RULE 4: SUSPICIOUS REPEATED CONNECTIONS
 * Many repeat connections from one source to the same destination port, that are NOT already
 * explained by the other three rules (sources already alerted, and login ports, are skipped).
 * Settings: config/config.json -> "suspicious_activity".
 */
const { groupBy, addTrigger, slideCount } = require('./common');

function detectSuspicious(rows, config, skipSources) {
  const cfg = config.suspicious_activity;
  const ignore = new Set(config.ignore_sources || []);
  const logins = new Set(config.brute_force.login_ports);
  const syns = rows.filter((r) =>
    r.isSyn && r.dstPort !== null && !logins.has(r.dstPort) && !ignore.has(r.src) && !skipSources.has(r.src));
  const alerts = [];

  for (const [, list] of groupBy(syns, (r) => r.src + '|' + r.dst + '|' + r.dstPort)) {
    const episodes = [];
    slideCount(list, cfg.window_seconds, cfg.connection_count,
      (left, right) => addTrigger(episodes, list, left, right, cfg.window_seconds));
    for (const ep of episodes) {
      const slice = list.slice(ep.startIdx, ep.endIdx + 1);
      alerts.push({
        src: slice[0].src, dst: slice[0].dst,
        ruleId: 'NET-REPEAT', rawType: 'suspicious_activity',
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

module.exports = { detectSuspicious };
