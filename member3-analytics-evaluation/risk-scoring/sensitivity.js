// sensitivity.js
// Sensitivity analysis for the report: start from a "typical" incident, then change
// ONE factor at a time and watch how the risk score moves.
//
// Run:  node eval/sensitivity.js
// Output: a table in the terminal and data/sensitivity.csv (open it in Excel or
// Google Sheets and make a line chart for each factor).
//
// What to say in the report: which factors move the score the most? Is that
// what you intended? (The weights in config.js decide this.)

const fs = require("fs");
const path = require("path");
const { scoreIncident } = require("./scoring");
const cfg = require("../config");

// A typical brute-force incident seen by Wazuh only.
const base = {
  attempts: 50,
  targets: ["t1"],
  ports: [22],
  bytes: 50000,
  eventsPerMin: 30,
  confidence: 0.8,
  sources: ["wazuh"],
};

const range = (n) => Array.from({ length: n }, (_, i) => i + 1);

const sweeps = [
  { factor: "attempts", values: [0, 1, 5, 10, 50, 100, 500, 1000, 5000], apply: (v) => ({ attempts: v }) },
  { factor: "ports", values: [0, 1, 5, 10, 25, 50, 100, 200], apply: (v) => ({ ports: range(v) }) },
  { factor: "systems", values: [0, 1, 2, 3, 4], apply: (v) => ({ targets: range(v).map((i) => "t" + i) }) },
  { factor: "bytes", values: [0, 1000, 10000, 100000, 1000000, 10000000, 100000000], apply: (v) => ({ bytes: v }) },
  { factor: "eventsPerMin", values: [0, 5, 15, 30, 60, 120, 600], apply: (v) => ({ eventsPerMin: v }) },
  { factor: "confidence", values: [0, 0.25, 0.5, 0.75, 1], apply: (v) => ({ confidence: v }) },
];

const rows = [["factor", "value", "score", "band"]];

console.log("Baseline: BRUTE_FORCE, 50 attempts, 1 system, 1 port, 50 KB, 30 events/min, confidence 0.8\n");

for (const sweep of sweeps) {
  console.log(`--- ${sweep.factor} ---`);
  for (const v of sweep.values) {
    const summary = { ...base, ...sweep.apply(v) };
    const r = scoreIncident(summary, "BRUTE_FORCE", ["BRUTE_FORCE"], cfg);
    console.log(`  ${String(v).padEnd(10)} score ${String(r.score).padEnd(4)} ${r.band}`);
    rows.push([sweep.factor, v, r.score, r.band]);
  }
}

// Attack type sweep
console.log("--- attack type ---");
for (const type of ["PORT_SCAN", "SUSPICIOUS", "BRUTE_FORCE", "HIGH_VOLUME"]) {
  const r = scoreIncident(base, type, [type], cfg);
  console.log(`  ${type.padEnd(12)} score ${String(r.score).padEnd(4)} ${r.band}`);
  rows.push(["attack_type", type, r.score, r.band]);
}

// Bonus effect
const both = scoreIncident({ ...base, sources: ["network", "wazuh"] }, "BRUTE_FORCE", ["BRUTE_FORCE"], cfg);
console.log(`--- correlation bonus ---\n  one sensor ${scoreIncident(base, "BRUTE_FORCE", ["BRUTE_FORCE"], cfg).score}, both sensors ${both.score}`);
rows.push(["sources", "network+wazuh", both.score, both.band]);

const out = path.join(__dirname, "..", "data", "sensitivity.csv");
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, rows.map((r) => r.join(",")).join("\n"));
console.log(`\nSaved ${out}`);
