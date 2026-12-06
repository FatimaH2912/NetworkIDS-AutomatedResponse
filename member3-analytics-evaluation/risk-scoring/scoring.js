// scoring.js
// PIECE 4: turn an incident into a risk score from 0 to 100.
//
// The recipe:
//   1. Turn every factor into a number from 0 to 1 ("normalizing").
//   2. Multiply each by its weight and add them up.
//   3. Multiply by a confidence factor (unsure detections score lower).
//   4. Add bonus points for correlation / multi-stage attacks.
//   5. Keep the result between 0 and 100.
//
//   score = 100 x (sum of weight x factor) x (0.5 + 0.5 x confidence) + bonuses

const defaultConfig = require("../config");

// "Log-saturating": grows quickly at first, then flattens. Good for counts that
// can be huge (a million packets should not completely dwarf a thousand).
// logSat(0)=0, logSat(max)=1, anything bigger is capped at 1.
function logSat(value, max) {
  if (value <= 0) return 0;
  return Math.min(1, Math.log10(1 + value) / Math.log10(1 + max));
}

// "Linear with a cap": half of the cap gives 0.5, the cap or more gives 1.
function linCap(value, cap) {
  if (value <= 0) return 0;
  return Math.min(1, value / cap);
}

// Which band does a score fall in? (Low / Medium / High / Critical)
function bandFor(score, cfg = defaultConfig) {
  for (const [min, name] of cfg.bands) {
    if (score >= min) return name;
  }
  return "Low";
}

// summary = output of summarize(); attackType/matched = output of classify().
function scoreIncident(summary, attackType, matched, cfg = defaultConfig) {
  // Step 1: every factor becomes 0..1
  const factors = {
    type: cfg.typeSeverity[attackType] || 0,
    attempts: logSat(summary.attempts, cfg.caps.attempts),
    systems: linCap(summary.targets.length, cfg.totalSystems),
    ports: linCap(summary.portCount ?? summary.ports.length, cfg.caps.ports),
    volume: logSat(summary.bytes, cfg.caps.bytes),
    frequency: linCap(summary.eventsPerMin, cfg.caps.eventsPerMin),
  };

  // Step 2: weighted sum
  let weighted = 0;
  for (const name of Object.keys(factors)) {
    weighted += cfg.weights[name] * factors[name];
  }

  // Step 3: confidence multiplier. Confidence 1 keeps the full score,
  // confidence 0 halves it.
  const confidenceMultiplier = 0.5 + 0.5 * summary.confidence;
  let score = 100 * weighted * confidenceMultiplier;

  // Step 4: bonuses
  let bonus = 0;
  if (summary.sources.length > 1) bonus += cfg.correlationBonus; // both sensors agree
  if (matched.length > 1) bonus += cfg.multiTypeBonus; // multi-stage attack
  if (attackType === "NORMAL") bonus = 0; // never boost normal traffic

  // Step 5: clamp to 0..100
  score = Math.max(0, Math.min(100, Math.round(score + bonus)));

  return {
    score,
    band: bandFor(score, cfg),
    factors, // keep these: great for explaining a score in the report/dashboard
    confidenceMultiplier,
    bonus,
  };
}

module.exports = { logSat, linCap, bandFor, scoreIncident };