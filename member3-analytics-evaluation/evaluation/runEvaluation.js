// runEvaluation.js
// PIECE 6b: run every labelled scenario through the three setups and compare.
//   network-only  = only Member 1's alerts
//   wazuh-only    = only Member 2's alerts
//   hybrid        = both, merged
//
// Run it with:   node eval/runEvaluation.js
//
// REMINDER: with mock data these numbers only prove your CODE works.
// Your report needs numbers from REAL runs on the test systems.

const { buildScenarios } = require("../mock-input/mockAlerts");
const { buildIncidents } = require("../correlation/correlator");
const { overallMetrics, perClassMetrics, confusionMatrix } = require("./metrics");

const CLASSES = ["PORT_SCAN", "BRUTE_FORCE", "HIGH_VOLUME", "SUSPICIOUS"];
const LABELS = ["NORMAL", ...CLASSES];

const pct = (x) => (x === null ? "n/a" : (x * 100).toFixed(1) + "%");

// Runs all scenarios in one mode and returns a list of {expected, predicted, ...}.
function evaluateMode(mode, scenarios) {
  return scenarios.map((s) => {
    const incidents = buildIncidents(s.alerts, { mode }).filter((i) => i.src_ip === s.ip);
    const top = incidents[0]; // highest risk incident for this IP
    return {
      name: s.name,
      testCase: s.testCase,
      expected: s.expected,
      predicted: top ? top.attack_type : "NORMAL",
      score: top ? top.risk_score : 0,
      band: top ? top.risk_band : "-",
    };
  });
}

function main() {
  const scenarios = buildScenarios();

  // 1. Per-scenario results for the HYBRID setup
  const hybrid = evaluateMode("hybrid", scenarios);
  console.log("\n=== HYBRID: result for each scenario ===");
  console.log("Scenario".padEnd(36) + "Expected".padEnd(13) + "Predicted".padEnd(13) + "Score".padEnd(7) + "Band");
  for (const r of hybrid) {
    const ok = r.predicted === r.expected ? " " : "  <-- MISMATCH";
    console.log(
      r.name.padEnd(36) + r.expected.padEnd(13) + r.predicted.padEnd(13) +
      String(r.score).padEnd(7) + r.band + ok
    );
  }

  // 2. Three-way comparison
  console.log("\n=== Network-only vs Wazuh-only vs Hybrid ===");
  console.log("Mode".padEnd(14) + "Accuracy".padEnd(11) + "Precision".padEnd(11) + "Recall".padEnd(9) + "FPR".padEnd(8) + "FNR");
  const all = {};
  for (const mode of ["network", "wazuh", "hybrid"]) {
    all[mode] = evaluateMode(mode, scenarios);
    const m = overallMetrics(all[mode]);
    console.log(
      (mode + "-only").replace("hybrid-only", "hybrid").padEnd(14) +
      pct(m.accuracy).padEnd(11) + pct(m.precision).padEnd(11) +
      pct(m.recall).padEnd(9) + pct(m.fpr).padEnd(8) + pct(m.fnr)
    );
  }

  // 3. Per-class detail for hybrid
  console.log("\n=== Hybrid: per attack type ===");
  const pc = perClassMetrics(all.hybrid, CLASSES);
  for (const c of CLASSES) {
    console.log(c.padEnd(13) + "precision " + pct(pc[c].precision).padEnd(8) + "recall " + pct(pc[c].recall));
  }

  // 4. Confusion matrix for hybrid
  console.log("\n=== Hybrid confusion matrix (rows = real, columns = predicted) ===");
  const cm = confusionMatrix(all.hybrid, LABELS);
  console.log("".padEnd(13) + LABELS.map((l) => l.slice(0, 11).padEnd(12)).join(""));
  for (const e of LABELS) {
    console.log(e.padEnd(13) + LABELS.map((p) => String(cm[e][p]).padEnd(12)).join(""));
  }
  console.log("");
}

if (require.main === module) main();

module.exports = { evaluateMode };
