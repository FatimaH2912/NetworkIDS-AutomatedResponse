// server.js
// The Express API. Run it with:   npm install   then   npm start
//
// NOT TESTED here (Express could not be installed in my environment), but all
// the real logic lives in output/handlers.js, which IS tested. This file only
// connects URLs to those functions. Member 4 (backend) will likely merge these
// routes into the team's main Express app.
//
// Routes:
//   POST  /alerts?format=auto|group|shared|wazuh|network   send one alert or a list (default auto:
//                                               Members 1 and 2 group format is detected for you)
//   POST  /responses                            Member 2's Wazuh block/unblock reports (updates the blocklist)
//   GET   /alerts                               all stored alerts (used by eval/replayModes.js)
//   GET   /incidents                            list incidents, highest risk first
//   GET   /incidents/:id                        one incident + its evidence (raw alerts)
//   PATCH /incidents/:id/status                 body: { "status": "investigating" }
//   GET   /blocklist, GET /audit                response records (Test 6)
//   GET   /health

const express = require("express");
const { createMemoryStore } = require("./store.memory");
const { ingestAlerts, ingestResponses, getIncidentWithEvidence, VALID_STATUSES } = require("./handlers");

// Use Supabase when its settings are present, otherwise keep data in memory.
const store = process.env.SUPABASE_URL
  ? require("./store.supabase").createSupabaseStore()
  : createMemoryStore();

const app = express();
app.use(express.json({ limit: "5mb" }));

// Very simple protection: if API_KEY is set, every request must send it in the
// "x-api-key" header. Real user login/roles (Test 7) belongs to Members 4 and 5.
app.use((req, res, next) => {
  if (process.env.API_KEY && req.get("x-api-key") !== process.env.API_KEY) {
    return res.status(401).json({ error: "missing or wrong x-api-key" });
  }
  next();
});

// Wraps a route so any error becomes a clean 500 response instead of a crash.
const route = (fn) => (req, res) =>
  fn(req, res).catch((err) => {
    console.error(err);
    res.status(500).json({ error: err.message });
  });

app.get("/health", (req, res) => res.json({ ok: true, storage: process.env.SUPABASE_URL ? "supabase" : "memory" }));

app.post("/alerts", route(async (req, res) => {
  const format = req.query.format || "auto";
  if (!["auto", "group", "shared", "wazuh", "network"].includes(format)) {
    return res.status(400).json({ error: "format must be auto, group, shared, wazuh or network" });
  }
  const result = await ingestAlerts(store, req.body, { format });
  // 200 if at least something was accepted, 400 if everything was rejected
  res.status(result.accepted > 0 ? 200 : 400).json(result);
}));

// Member 2's Active Response reports, e.g. {"action":"block","source_ip":"...","status":"completed"}
app.post("/responses", route(async (req, res) => {
  const results = await ingestResponses(store, req.body);
  res.json({ processed: results.length, results });
}));

app.get("/alerts", route(async (req, res) => res.json(await store.listAlerts())));

app.get("/incidents", route(async (req, res) => {
  res.json(await store.listIncidents());
}));

app.get("/incidents/:id", route(async (req, res) => {
  const inc = await getIncidentWithEvidence(store, req.params.id);
  if (!inc) return res.status(404).json({ error: "incident not found" });
  res.json(inc);
}));

app.patch("/incidents/:id/status", route(async (req, res) => {
  const { status } = req.body || {};
  if (!VALID_STATUSES.includes(status)) {
    return res.status(400).json({ error: "status must be one of " + VALID_STATUSES.join(", ") });
  }
  const inc = await store.setIncidentStatus(req.params.id, status);
  if (!inc) return res.status(404).json({ error: "incident not found" });
  res.json(inc);
}));

app.get("/blocklist", route(async (req, res) => res.json(await store.listBlocklist())));
app.get("/audit", route(async (req, res) => res.json(await store.listAudit())));

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`Analytics API listening on http://localhost:${port}`));