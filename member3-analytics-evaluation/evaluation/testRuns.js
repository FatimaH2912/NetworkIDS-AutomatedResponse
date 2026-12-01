// testRuns.js
// Records REAL test runs (ground truth + timing) and turns them into metrics.
//
// Workflow for each attack you run on the test VMs:
//   1.  node eval/testRuns.js start 2 PORT_SCAN 10.0.0.50 "nmap -sS fast"
//         -> notes the attack START time and gives you a run id (e.g. R001)
//   2.  ...launch the attack (Nmap/Hydra/hping3, on designated test systems only)...
//   3.  node eval/testRuns.js end R001
//         -> notes the attack END time
//   4.  node eval/testRuns.js finish R001
//         -> asks the running API (GET /incidents) what was detected, and records
//            predicted type, score, band and DETECTION LATENCY (seconds)
//   5.  node eval/testRuns.js report
//         -> accuracy, precision, recall, FPR, FNR, latency, per test case
//
// For a NORMAL traffic run (test case 1) use expected = NORMAL.
// Results are stored in data/test_runs.json (include this file in your report evidence).

const fs = require("fs");
const path = require("path");
const { overallMetrics, perClassMetrics, latencyStats } = require("./metrics");

const FILE = path.join(__dirname, "..", "data", "test_runs.json");
const API_URL = process.env.API_URL || "http://localhost:3000";
const CLASSES = ["PORT_SCAN", "BRUTE_FORCE", "HIGH_VOLUME", "SUSPICIOUS"];

function load() {
  try {
    return JSON.parse(fs.readFileSync(FILE, "utf8"));
  } catch {
    return [];
  }
}
function save(runs) {
  fs.mkdirSync(path.dirname(FILE), { recursive: true });
  fs.writeFileSync(FILE, JSON.stringify(runs, null, 2));
}

// ---- pure functions (these are unit tested) ----

function newRun(runs, { testCase, expected, srcIp, note = "" }, now = new Date()) {
  const id = "R" + String(runs.length + 1).padStart(3, "0");
  return {
    run_id: id,
    test_case: Number(testCase),
    expected,
    src_ip: srcIp,
    note,
    attack_start: now.toISOString(),
    attack_end: null,
    predicted: null,
    score: null,
    band: null,
    incident_id: null,
    detected_at: null,
    latency_sec: null,
  };
}

// Fills in the result of a run from a list of incidents (as returned by the API).
function recordResult(run, incidents) {
  const startMs = Date.parse(run.attack_start);
  // Only incidents for this IP that were created after the attack started.
  const mine = incidents
    .filter((i) => i.src_ip === run.src_ip)
    .filter((i) => !i.created_at || Date.parse(i.created_at) >= startMs)
    .sort((a, b) => b.risk_score - a.risk_score);
  const top = mine[0];

  const updated = { ...run };
  if (!top) {
    updated.predicted = "NORMAL"; // no incident = the system said "nothing happened"
    updated.score = 0;
    updated.band = "-";
  } else {
    updated.predicted = top.attack_type;
    updated.score = top.risk_score;
    updated.band = top.risk_band;
    updated.incident_id = top.incident_id;
    updated.detected_at = top.created_at || null;
    updated.latency_sec = top.created_at ? (Date.parse(top.created_at) - startMs) / 1000 : null;
  }
  return updated;
}

function buildReport(runs) {
  const done = runs.filter((r) => r.predicted !== null);
  const results = done.map((r) => ({ expected: r.expected, predicted: r.predicted }));
  const latencies = done.filter((r) => r.latency_sec !== null && r.expected !== "NORMAL" && r.predicted === r.expected)
    .map((r) => r.latency_sec);
  return {
    runs: done.length,
    overall: overallMetrics(results),
    perClass: perClassMetrics(results, CLASSES),
    latency: latencyStats(latencies), // only for attacks that were detected correctly
  };
}

// ---- command line ----

const pct = (x) => (x === null ? "n/a" : (x * 100).toFixed(1) + "%");

async function main() {
  const [cmd, ...args] = process.argv.slice(2);
  const runs = load();

  if (cmd === "start") {
    const [testCase, expected, srcIp, ...note] = args;
    if (!testCase || !expected || !srcIp) {
      console.log('Usage: node eval/testRuns.js start <testCase 1-7> <EXPECTED_TYPE|NORMAL> <srcIp> ["note"]');
      return;
    }
    const run = newRun(runs, { testCase, expected, srcIp, note: note.join(" ") });
    runs.push(run);
    save(runs);
    console.log(`Started ${run.run_id} at ${run.attack_start}. Launch the attack now.`);
  } else if (cmd === "end") {
    const run = runs.find((r) => r.run_id === args[0]);
    if (!run) return console.log("Run not found");
    run.attack_end = new Date().toISOString();
    save(runs);
    console.log(`Ended ${run.run_id} at ${run.attack_end}`);
  } else if (cmd === "finish") {
    const idx = runs.findIndex((r) => r.run_id === args[0]);
    if (idx < 0) return console.log("Run not found");
    const res = await fetch(`${API_URL}/incidents`, { headers: process.env.API_KEY ? { "x-api-key": process.env.API_KEY } : {} });
    const incidents = await res.json();
    runs[idx] = recordResult(runs[idx], incidents);
    save(runs);
    const r = runs[idx];
    console.log(`${r.run_id}: expected ${r.expected}, predicted ${r.predicted}, score ${r.score} (${r.band}), latency ${r.latency_sec}s`);
  } else if (cmd === "report") {
    const rep = buildReport(runs);
    console.log(`\nRuns with results: ${rep.runs}`);
    const o = rep.overall;
    console.log(`TP ${o.TP}  FP ${o.FP}  FN ${o.FN}  TN ${o.TN}`);
    console.log(`Accuracy ${pct(o.accuracy)} | Precision ${pct(o.precision)} | Recall ${pct(o.recall)} | FPR ${pct(o.fpr)} | FNR ${pct(o.fnr)}`);
    const l = rep.latency;
    console.log(`Detection latency (correct detections): n=${l.count}, mean ${l.mean}, median ${l.median}, max ${l.max} seconds`);
    for (const c of CLASSES) {
      const p = rep.perClass[c];
      console.log(`${c.padEnd(12)} precision ${pct(p.precision).padEnd(7)} recall ${pct(p.recall)}`);
    }
    console.log("\nRun-by-run:");
    for (const r of runs) {
      console.log(`${r.run_id} case ${r.test_case} ${String(r.expected).padEnd(12)} -> ${String(r.predicted).padEnd(12)} score ${r.score} latency ${r.latency_sec}s  ${r.note}`);
    }
  } else {
    console.log("Commands: start | end | finish | report");
  }
}

if (require.main === module) main().catch((e) => console.error(e));

module.exports = { newRun, recordResult, buildReport };
