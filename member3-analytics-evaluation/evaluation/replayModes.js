// replayModes.js
// The REAL three-way comparison (network-only vs Wazuh-only vs hybrid).
//
// It takes the real runs you logged with testRuns.js (the ground truth) and the
// real alerts stored by the API, then replays the SAME alerts through each mode.
//
// Run (API must be running and holding the alerts from your test runs):
//   node eval/replayModes.js
//
// To use a saved file instead of the API:   node eval/replayModes.js alerts.json

const fs = require("fs");
const path = require("path");
const { buildIncidents } = require("../correlation/correlator");
const { overallMetrics, perClassMetrics } = require("./metrics");

const RUNS_FILE = path.join(__dirname, "..", "data", "test_runs.json");
const API_URL = process.env.API_URL || "http://localhost:3000";
const CLASSES = ["PORT_SCAN", "BRUTE_FORCE", "HIGH_VOLUME", "SUSPICIOUS"];
const pct = (x) => (x === null ? "n/a" : (x * 100).toFixed(1) + "%");

// Pure function (unit tested): for each run, replay its alerts in one mode.
function evaluateRuns(runs, alerts, mode) {
  return runs.map((run) => {
    const startMs = Date.parse(run.attack_start) - 60 * 1000; // small safety margin
    const endMs = run.attack_end ? Date.parse(run.attack_end) + 2 * 60 * 1000 : Infinity;
    const mine = alerts.filter((a) => {
      const t = Date.parse(a.timestamp);
      return a.src_ip === run.src_ip && t >= startMs && t <= endMs;
    });
    const top = mine.length ? buildIncidents(mine, { mode })[0] : null;
    return {
      run_id: run.run_id,
      testCase: run.test_case,
      expected: run.expected,
      predicted: top ? top.attack_type : "NORMAL",
      score: top ? top.risk_score : 0,
    };
  });
}

async function main() {
  const runs = JSON.parse(fs.readFileSync(RUNS_FILE, "utf8"));
  let alerts;
  if (process.argv[2]) alerts = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
  else {
    const res = await fetch(`${API_URL}/alerts`, { headers: process.env.API_KEY ? { "x-api-key": process.env.API_KEY } : {} });
    alerts = await res.json();
  }

  console.log(`\n${runs.length} runs, ${alerts.length} stored alerts\n`);
  console.log("Mode".padEnd(14) + "Accuracy".padEnd(11) + "Precision".padEnd(11) + "Recall".padEnd(9) + "FPR".padEnd(8) + "FNR");
  const byMode = {};
  for (const mode of ["network", "wazuh", "hybrid"]) {
    byMode[mode] = evaluateRuns(runs, alerts, mode);
    const m = overallMetrics(byMode[mode]);
    console.log(
      (mode === "hybrid" ? "hybrid" : mode + "-only").padEnd(14) +
        pct(m.accuracy).padEnd(11) + pct(m.precision).padEnd(11) + pct(m.recall).padEnd(9) + pct(m.fpr).padEnd(8) + pct(m.fnr)
    );
  }

  console.log("\nRecall per attack type:");
  console.log("Type".padEnd(14) + "network".padEnd(10) + "wazuh".padEnd(10) + "hybrid");
  for (const c of CLASSES) {
    const r = (mode) => pct(perClassMetrics(byMode[mode], [c])[c].recall);
    console.log(c.padEnd(14) + r("network").padEnd(10) + r("wazuh").padEnd(10) + r("hybrid"));
  }
  console.log("");
}

if (require.main === module) main().catch((e) => console.error(e));

module.exports = { evaluateRuns };
