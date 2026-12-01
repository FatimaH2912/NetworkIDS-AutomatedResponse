'use strict';
/** Small helpers shared by the four rules. */

function groupBy(rows, keyFn) {
  const m = new Map();
  for (const r of rows) {
    const k = keyFn(r);
    if (!m.has(k)) m.set(k, []);
    m.get(k).push(r);
  }
  return m;
}

function mostCommon(values) {
  const c = new Map();
  let best = values[0];
  for (const v of values) {
    c.set(v, (c.get(v) || 0) + 1);
    if (c.get(v) > c.get(best)) best = v;
  }
  return best;
}

/**
 * One attack triggers the rule many times in a row (every new packet keeps the count high).
 * This joins triggers that are close together into ONE episode, so one attack = one alert.
 */
function addTrigger(episodes, list, left, right, gapSeconds) {
  const last = episodes[episodes.length - 1];
  if (last && list[right].time - list[last.endIdx].time <= gapSeconds) last.endIdx = right;
  else episodes.push({ startIdx: left, endIdx: right });
}

/** Sliding window over time-sorted rows: calls onTrigger(left, right) whenever count(window) >= needed. */
function slideCount(list, windowSeconds, needed, onTrigger) {
  let left = 0;
  for (let right = 0; right < list.length; right++) {
    while (list[right].time - list[left].time > windowSeconds) left++;
    if (right - left + 1 >= needed) onTrigger(left, right);
  }
}

const PROTO = { 6: 'TCP', 17: 'UDP', 1: 'ICMP' };
const protoName = (n) => PROTO[n] || String(n);

module.exports = { groupBy, mostCommon, addTrigger, slideCount, protoName };
