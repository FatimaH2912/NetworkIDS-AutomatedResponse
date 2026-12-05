// analytics.test.js
// Run all tests with:   node --test
// (Node has a built-in test runner, so there is nothing to install.)

const test = require("node:test");
const assert = require("node:assert");

const { createAlert, validateAlert } = require("../mock-input/schema");
const { summarize, classify } = require("../classification/classifier");
const { logSat, linCap, bandFor, scoreIncident } = require("../risk-scoring/scoring");
const { dedupe, buildIncidents } = require("../correlation/correlator");
const { portScan, bruteForce, flood } = require("../mock-input/mockAlerts");
const { overallMetrics, latencyStats } = require("../evaluation/metrics");

// Helper: classify a list of alerts and return just the attack type.
const typeOf = (alerts) => classify(summarize(alerts)).attackType;

// ---------- schema ----------
test("valid alert passes validation", () => {
  const a = createAlert({ src_ip: "1.2.3.4", source: "network" });
  assert.deepStrictEqual(validateAlert(a), []);
});

test("bad alert is rejected with reasons", () => {
  const a = createAlert({ src_ip: "", source: "other", detection_confidence: 2 });
  assert.ok(validateAlert(a).length >= 3);
});

// ---------- classifier: boundary tests ----------
test("9 ports is NOT a port scan, 10 ports IS", () => {
  assert.strictEqual(typeOf(portScan("1.1.1.1", { ports: 9 })), "NORMAL");
  assert.strictEqual(typeOf(portScan("1.1.1.1", { ports: 10 })), "PORT_SCAN");
});

test("4 failed logins is NOT brute force, 5 IS", () => {
  const four = bruteForce("2.2.2.2", { attempts: 4, network: false });
  const five = bruteForce("2.2.2.2", { attempts: 5, network: false });
  assert.notStrictEqual(typeOf(four), "BRUTE_FORCE");
  assert.strictEqual(typeOf(five), "BRUTE_FORCE");
});

test("network-only repeated SSH connections count as brute force", () => {
  const alerts = bruteForce("2.2.2.2", { attempts: 30, wazuh: false });
  assert.strictEqual(typeOf(alerts), "BRUTE_FORCE");
});

test("high packet rate is HIGH_VOLUME", () => {
  assert.strictEqual(typeOf(flood("3.3.3.3", { packetsPerSec: 2000 })), "HIGH_VOLUME");
  assert.notStrictEqual(typeOf(flood("3.3.3.3", { packetsPerSec: 100 })), "HIGH_VOLUME");
});

test("when two types match, precedence picks one and records the other", () => {
  const alerts = [...portScan("4.4.4.4", { ports: 50 }), ...bruteForce("4.4.4.4", { attempts: 50 })];
  const result = classify(summarize(alerts));
  assert.strictEqual(result.attackType, "BRUTE_FORCE");
  assert.ok(result.matched.includes("PORT_SCAN"));
});

test("both sensors reporting the same attempts are not double counted", () => {
  const s = summarize(bruteForce("5.5.5.5", { attempts: 50 })); // wazuh 50 + network 50
  assert.strictEqual(s.events, 50);
});

// ---------- scoring ----------
test("normalizers behave at 0, cap and above cap", () => {
  assert.strictEqual(logSat(0, 1000), 0);
  assert.ok(Math.abs(logSat(1000, 1000) - 1) < 1e-9);
  assert.strictEqual(logSat(1e9, 1000), 1);
  assert.strictEqual(linCap(50, 100), 0.5);
  assert.strictEqual(linCap(500, 100), 1);
});

test("bands match the score ranges", () => {
  assert.strictEqual(bandFor(0), "Low");
  assert.strictEqual(bandFor(24), "Low");
  assert.strictEqual(bandFor(25), "Medium");
  assert.strictEqual(bandFor(50), "High");
  assert.strictEqual(bandFor(80), "High");
  assert.strictEqual(bandFor(81), "Critical");
  assert.strictEqual(bandFor(100), "Critical");
});

test("score always stays between 0 and 100", () => {
  for (const alerts of [
    portScan("6.6.6.6", { ports: 1000 }),
    flood("6.6.6.6", { packetsPerSec: 1000000 }),
    bruteForce("6.6.6.6", { attempts: 100000 }),
  ]) {
    const s = summarize(alerts);
    const { attackType, matched } = classify(s);
    const r = scoreIncident(s, attackType, matched);
    assert.ok(r.score >= 0 && r.score <= 100);
  }
});

test("lower confidence gives a lower score", () => {
  const hi = summarize(portScan("7.7.7.7", { ports: 50, confidence: 1 }));
  const lo = summarize(portScan("7.7.7.7", { ports: 50, confidence: 0.1 }));
  const a = scoreIncident(hi, "PORT_SCAN", ["PORT_SCAN"]).score;
  const b = scoreIncident(lo, "PORT_SCAN", ["PORT_SCAN"]).score;
  assert.ok(a > b);
});

test("more attempts gives a higher score", () => {
  const small = summarize(bruteForce("8.8.8.8", { attempts: 10 }));
  const big = summarize(bruteForce("8.8.8.8", { attempts: 500 }));
  const a = scoreIncident(small, "BRUTE_FORCE", ["BRUTE_FORCE"]).score;
  const b = scoreIncident(big, "BRUTE_FORCE", ["BRUTE_FORCE"]).score;
  assert.ok(b > a);
});

// ---------- dedup and correlation ----------
test("the same alert sent twice is counted once", () => {
  const a = portScan("9.9.9.9", { ports: 20 })[0];
  assert.strictEqual(dedupe([a, { ...a }]).length, 1);
});

test("network + Wazuh alerts for the same IP merge into one incident", () => {
  const alerts = bruteForce("10.1.1.1", { attempts: 60 });
  const incidents = buildIncidents(alerts);
  assert.strictEqual(incidents.length, 1);
  assert.deepStrictEqual(incidents[0].sources, ["network", "wazuh"]);
  assert.strictEqual(incidents[0].correlated, true);
});

test("hybrid incident scores higher than the same attack seen by one sensor", () => {
  const alerts = bruteForce("10.1.1.2", { attempts: 60 });
  const hybrid = buildIncidents(alerts, { mode: "hybrid" })[0].risk_score;
  const wazuhOnly = buildIncidents(alerts, { mode: "wazuh" })[0].risk_score;
  assert.ok(hybrid > wazuhOnly);
});

test("alerts far apart in time become separate incidents", () => {
  const first = portScan("10.2.2.2", { ports: 30, startSec: 0 });
  const later = portScan("10.2.2.2", { ports: 30, startSec: 20 * 60 }); // 20 minutes later
  assert.strictEqual(buildIncidents([...first, ...later]).length, 2);
});

test("different IPs never merge", () => {
  const alerts = [...portScan("10.3.3.1", { ports: 30 }), ...portScan("10.3.3.2", { ports: 30 })];
  assert.strictEqual(buildIncidents(alerts).length, 2);
});

test("normal traffic creates no incident", () => {
  const quiet = portScan("10.4.4.4", { ports: 3 });
  assert.strictEqual(buildIncidents(quiet).length, 0);
});

// ---------- metrics (checked by hand: TP=18, FP=4, FN=2, TN=76) ----------
test("metrics match a hand calculation", () => {
  const results = [];
  const push = (n, expected, predicted) => {
    for (let i = 0; i < n; i++) results.push({ expected, predicted });
  };
  push(18, "PORT_SCAN", "PORT_SCAN"); // TP
  push(2, "PORT_SCAN", "NORMAL"); // FN
  push(4, "NORMAL", "PORT_SCAN"); // FP
  push(76, "NORMAL", "NORMAL"); // TN
  const m = overallMetrics(results);
  assert.strictEqual(m.TP, 18);
  assert.ok(Math.abs(m.accuracy - 0.94) < 1e-9);
  assert.ok(Math.abs(m.precision - 18 / 22) < 1e-9);
  assert.ok(Math.abs(m.recall - 0.9) < 1e-9);
  assert.ok(Math.abs(m.fpr - 0.05) < 1e-9);
  assert.ok(Math.abs(m.fnr - 0.1) < 1e-9);
});

test("latency stats: mean, median and max", () => {
  const s = latencyStats([2, 4, 6, 8]);
  assert.strictEqual(s.mean, 5);
  assert.strictEqual(s.median, 5);
  assert.strictEqual(s.max, 8);
});