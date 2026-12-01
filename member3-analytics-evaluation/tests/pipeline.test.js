// pipeline.test.js
// Tests for the parts built on top of the core: converters, ingestion, the
// controlled-response safety checks (Test 6), the run logger and the replay.
// Run all tests with:   node --test

const test = require("node:test");
const assert = require("node:assert");

const { fromWazuhAlert, fromNetworkAlert } = require("../mock-input/converters");
const { ingestAlerts, getIncidentWithEvidence } = require("../output/handlers");
const { createMemoryStore } = require("../output/store.memory");
const { portScan, bruteForce, flood } = require("../mock-input/mockAlerts");
const { newRun, recordResult, buildReport } = require("../evaluation/testRuns");
const { evaluateRuns } = require("../evaluation/replayModes");

// A typical-looking Wazuh alert (layout of alerts.json). Check against Member 2's real file.
const wazuhFail = (ip, sec, target = "10.0.0.11") => ({
  id: `w${sec}`,
  timestamp: `2026-11-22T14:00:${String(sec).padStart(2, "0")}.000+0000`,
  rule: { id: "5760", level: 5, description: "sshd: authentication failed.", groups: ["syslog", "sshd", "authentication_failed"] },
  agent: { id: "001", name: "target1", ip: target },
  data: { srcip: ip, srcuser: "root" },
});

// ---------- converters ----------
test("Wazuh alert converts to the shared format", () => {
  const a = fromWazuhAlert(wazuhFail("10.0.0.60", 1));
  assert.strictEqual(a.source, "wazuh");
  assert.strictEqual(a.src_ip, "10.0.0.60");
  assert.deepStrictEqual(a.dst_ips, ["10.0.0.11"]);
  assert.deepStrictEqual(a.dst_ports, [22]);
  assert.strictEqual(a.failed_auths, 1);
  assert.ok(a.timestamp.endsWith("Z"));
  assert.ok(a.detection_confidence > 0 && a.detection_confidence <= 1);
});

test("invalid-user Wazuh alert gets the suspicious hint", () => {
  const raw = wazuhFail("10.0.0.80", 1);
  raw.rule.description = "sshd: Attempt to login using a non-existent user (invalid user)";
  raw.rule.groups = ["sshd", "invalid_login"];
  assert.strictEqual(fromWazuhAlert(raw).hint, "suspicious");
});

test("network alert with different field names converts", () => {
  const a = fromNetworkAlert({ srcip: "10.0.0.50", time: "2026-11-22T14:00:00Z", ports: [1, 2, 3], count: 3, confidence: 0.9 });
  assert.strictEqual(a.source, "network");
  assert.strictEqual(a.src_ip, "10.0.0.50");
  assert.deepStrictEqual(a.dst_ports, [1, 2, 3]);
  assert.strictEqual(a.detection_confidence, 0.9);
});

// ---------- ingestion ----------
test("many single Wazuh failures add up to a brute-force incident", async () => {
  const store = createMemoryStore();
  const raws = Array.from({ length: 12 }, (_, i) => wazuhFail("10.0.0.60", i + 1));
  const result = await ingestAlerts(store, raws, { format: "wazuh" });
  assert.strictEqual(result.accepted, 12);
  assert.strictEqual(result.incidents.length, 1);
  assert.strictEqual(result.incidents[0].incident.attack_type, "BRUTE_FORCE");
});

test("bad alerts are rejected with reasons, good ones are still saved", async () => {
  const store = createMemoryStore();
  const good = portScan("10.0.0.50", { ports: 30 })[0];
  const bad = { ...good, alert_id: "bad-1", src_ip: "", detection_confidence: 5 };
  const result = await ingestAlerts(store, [good, bad]);
  assert.strictEqual(result.accepted, 1);
  assert.strictEqual(result.rejected.length, 1);
  assert.ok(result.rejected[0].problems.length >= 2);
});

test("sending the same alerts twice does not create a second incident", async () => {
  const store = createMemoryStore();
  const alerts = bruteForce("10.0.0.61", { attempts: 30 });
  await ingestAlerts(store, alerts);
  await ingestAlerts(store, alerts);
  assert.strictEqual((await store.listIncidents()).length, 1);
});

test("a later network alert merges into the existing incident and keeps its status", async () => {
  const store = createMemoryStore();
  await ingestAlerts(store, bruteForce("10.0.0.62", { attempts: 30, network: false }));
  const [first] = await store.listIncidents();
  await store.setIncidentStatus(first.incident_id, "investigating");
  await ingestAlerts(store, bruteForce("10.0.0.62", { attempts: 30, wazuh: false, startSec: 20 }));
  const all = await store.listIncidents();
  assert.strictEqual(all.length, 1);
  assert.deepStrictEqual(all[0].sources, ["network", "wazuh"]);
  assert.strictEqual(all[0].status, "investigating");
});

test("incident with evidence returns the raw alerts", async () => {
  const store = createMemoryStore();
  const r = await ingestAlerts(store, bruteForce("10.0.0.63", { attempts: 30 }));
  const full = await getIncidentWithEvidence(store, r.incidents[0].incident.incident_id);
  assert.strictEqual(full.evidence.length, full.alert_ids.length);
  assert.ok(full.evidence.length >= 2);
});

// ---------- controlled response (Test 6) ----------
test("high-risk incident on a designated system creates the full response chain", async () => {
  const store = createMemoryStore();
  // A heavy flood against 3 designated systems (a single-target flood only reaches ~70, see README)
  await ingestAlerts(store, flood("10.0.0.70", { packetsPerSec: 5000, targets: ["10.0.0.11", "10.0.0.12", "10.0.0.13"] }));
  const inc = (await store.listIncidents())[0];
  assert.ok(inc.risk_score >= 75, "test setup: expected a critical score, got " + inc.risk_score);
  const actions = (await store.listAudit()).map((a) => a.action);
  assert.ok(actions.includes("CRITICAL_ALERT"));
  assert.ok(actions.includes("BLOCK_REQUESTED"));
  const blocks = await store.listBlocklist();
  assert.strictEqual(blocks.length, 1);
  assert.strictEqual(blocks[0].status, "requested");
  assert.ok(Date.parse(blocks[0].expires_at) > Date.now());
});

test("NO block is requested when the target is not a designated test system", async () => {
  const store = createMemoryStore();
  await ingestAlerts(store, flood("10.0.0.71", { packetsPerSec: 5000, targets: ["192.168.99.1", "192.168.99.2", "192.168.99.3"] }));
  assert.strictEqual((await store.listBlocklist()).length, 0);
  const actions = (await store.listAudit()).map((a) => a.action);
  assert.ok(actions.includes("BLOCK_SKIPPED"));
});

test("a never-block address is never blocked", async () => {
  const store = createMemoryStore();
  await ingestAlerts(store, flood("10.0.0.1", { packetsPerSec: 5000, targets: ["10.0.0.11", "10.0.0.12", "10.0.0.13"] }));
  assert.ok((await store.listIncidents())[0].risk_score >= 75, "test setup: expected a critical score");
  assert.strictEqual((await store.listBlocklist()).length, 0);
});

test("low-risk incident triggers no response", async () => {
  const store = createMemoryStore();
  await ingestAlerts(store, portScan("10.0.0.72", { ports: 12 }));
  assert.strictEqual((await store.listBlocklist()).length, 0);
  assert.strictEqual((await store.listAudit()).length, 0);
});

// ---------- run logger ----------
test("recordResult computes predicted type and latency", () => {
  const run = newRun([], { testCase: 2, expected: "PORT_SCAN", srcIp: "10.0.0.50" }, new Date("2026-11-22T14:00:00Z"));
  const done = recordResult(run, [
    { src_ip: "10.0.0.50", attack_type: "PORT_SCAN", risk_score: 55, risk_band: "High", incident_id: "I1", created_at: "2026-11-22T14:00:07Z" },
    { src_ip: "10.0.0.99", attack_type: "HIGH_VOLUME", risk_score: 90, risk_band: "Critical", incident_id: "I2", created_at: "2026-11-22T14:00:03Z" },
  ]);
  assert.strictEqual(done.predicted, "PORT_SCAN");
  assert.strictEqual(done.latency_sec, 7);
});

test("no incident for a run means the system said NORMAL", () => {
  const run = newRun([], { testCase: 1, expected: "NORMAL", srcIp: "10.0.0.101" });
  assert.strictEqual(recordResult(run, []).predicted, "NORMAL");
});

test("report counts a missed attack as a false negative", () => {
  const runs = [
    { expected: "PORT_SCAN", predicted: "PORT_SCAN", latency_sec: 5 },
    { expected: "PORT_SCAN", predicted: "NORMAL", latency_sec: null },
    { expected: "NORMAL", predicted: "NORMAL", latency_sec: null },
  ];
  const rep = buildReport(runs);
  assert.strictEqual(rep.overall.TP, 1);
  assert.strictEqual(rep.overall.FN, 1);
  assert.strictEqual(rep.overall.TN, 1);
  assert.strictEqual(rep.latency.count, 1);
});

// ---------- replay (three-way comparison on recorded runs) ----------
test("replay: a scan is missed by wazuh-only but caught by network-only and hybrid", () => {
  const alerts = [
    ...portScan("10.0.0.50", { ports: 40 }),
    // a weak Wazuh firewall alert for the same IP
    { ...portScan("10.0.0.50", { ports: 2 })[0], source: "wazuh", alert_id: "wz-1" },
  ];
  const runs = [{ run_id: "R001", test_case: 2, expected: "PORT_SCAN", src_ip: "10.0.0.50", attack_start: "2026-11-22T13:59:30Z", attack_end: null }];
  assert.strictEqual(evaluateRuns(runs, alerts, "network")[0].predicted, "PORT_SCAN");
  assert.strictEqual(evaluateRuns(runs, alerts, "wazuh")[0].predicted, "NORMAL");
  assert.strictEqual(evaluateRuns(runs, alerts, "hybrid")[0].predicted, "PORT_SCAN");
});
