// metrics.js
// PIECE 6a: the maths for measuring how well the system works.
//
// Input: a list of results like { expected: "PORT_SCAN", predicted: "NORMAL" }.
// "NORMAL" means "no attack / no incident".
//
// Definitions used (write these in your report):
//   Attack run  = a test where we really launched an attack (expected is not NORMAL)
//   Normal run  = a test with only normal traffic (expected is NORMAL)
//
//   TP = attack run, system said the CORRECT attack type
//   FN = attack run, system said NORMAL or the WRONG attack type
//   FP = normal run, system raised an attack incident
//   TN = normal run, system said NORMAL
//
//   accuracy  = (TP + TN) / everything
//   precision = TP / (TP + FP)   "when it says attack, how often is it right?"
//   recall    = TP / (TP + FN)   "of the real attacks, how many did it catch?"
//   FPR       = FP / (FP + TN)   "how often does normal traffic raise a false alarm?"
//   FNR       = FN / (FN + TP)   "how many attacks slipped through?"

const ratio = (a, b) => (b === 0 ? null : a / b); // null = "cannot be calculated"

// Overall (attack vs normal) numbers.
function overallMetrics(results) {
  let TP = 0, FP = 0, FN = 0, TN = 0;
  for (const r of results) {
    const isAttack = r.expected !== "NORMAL";
    if (isAttack) {
      if (r.predicted === r.expected) TP++;
      else FN++;
    } else {
      if (r.predicted === "NORMAL") TN++;
      else FP++;
    }
  }
  return {
    TP, FP, FN, TN,
    accuracy: ratio(TP + TN, TP + TN + FP + FN),
    precision: ratio(TP, TP + FP),
    recall: ratio(TP, TP + FN),
    fpr: ratio(FP, FP + TN),
    fnr: ratio(FN, FN + TP),
  };
}

// Precision and recall for each attack type separately.
function perClassMetrics(results, classes) {
  const out = {};
  for (const c of classes) {
    const tp = results.filter((r) => r.expected === c && r.predicted === c).length;
    const fp = results.filter((r) => r.expected !== c && r.predicted === c).length;
    const fn = results.filter((r) => r.expected === c && r.predicted !== c).length;
    out[c] = { tp, fp, fn, precision: ratio(tp, tp + fp), recall: ratio(tp, tp + fn) };
  }
  return out;
}

// Rows = what it really was, columns = what the system said.
function confusionMatrix(results, labels) {
  const m = {};
  for (const e of labels) {
    m[e] = {};
    for (const p of labels) m[e][p] = 0;
  }
  for (const r of results) {
    if (m[r.expected] && m[r.expected][r.predicted] !== undefined) m[r.expected][r.predicted]++;
  }
  return m;
}

// Detection latency: how many seconds from attack start to the incident appearing.
// latencies = list of numbers in seconds.
function latencyStats(latencies) {
  if (latencies.length === 0) return { count: 0, mean: null, median: null, max: null };
  const sorted = [...latencies].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const median = sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  const mean = sorted.reduce((s, x) => s + x, 0) / sorted.length;
  return { count: sorted.length, mean, median, max: sorted[sorted.length - 1] };
}

module.exports = { overallMetrics, perClassMetrics, confusionMatrix, latencyStats };
