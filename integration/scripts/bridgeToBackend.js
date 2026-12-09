#!/usr/bin/env node
'use strict';
/**
 * FILE: integration/scripts/bridgeToBackend.js
 * LANGUAGE: Node.js
 *
 * WHAT IT DOES
 * Member 3 and Member 4 describe an incident differently, so something has to translate. This script reads
 * Member 3's incidents (GET /incidents and /incidents/:id on :3000) and POSTs each one to Member 4's ingest API
 * (POST /api/ingest/incidents, header X-Ingest-Key) in the format Member 4's validator demands ("scored incident",
 * schema_version "1.0"). It also sends Member 2's Wazuh agents and block results to Member 4's Wazuh endpoints, so the
 * dashboard's Wazuh page is filled with real pipeline data.
 *
 * THE TRANSLATION TABLE (agree on this with Members 3 and 4 and mention it in the report)
 *   Member 3 incident                    ->  Member 4 scored incident
 *   incident_id "INC-ip-ms"              ->  correlation_key "<ip>|<TYPE>|<10-minute bucket>"  (re-sending merges, no duplicates)
 *   attack_type HIGH_VOLUME              ->  attack_type DOS          (other names are identical)
 *   first_seen                           ->  detected_at
 *   src_ip / summary.targets[0]          ->  source_ip / destination_ip
 *   risk_score (0-100)                   ->  risk_score
 *   evidence = raw alerts                ->  alerts[] (each converted) + evidence[] (pcap file or log reference)
 *   status open/investigating/...        ->  not sent: the backend owns the status and starts at NEW
 *   score >= 81 / >= 61 / below          ->  recommended_response BLOCK_IP / MARK_SUSPICIOUS / NONE (Member 4's own table)
 *
 * The backend then decides for itself whether to auto-block (score >= AUTO_BLOCK_THRESHOLD and the address is inside
 * ALLOWED_RESPONSE_CIDRS, 192.168.56.0/24 by default) and writes the audit log entry.
 *
 * Exports toBackendIncident() etc. so selfCheck.js can test the conversion without any server.
 */
const { URLS, PATHS, http, readJsonl, firstExisting, say } = require('./common');
const fs = require('fs');

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

const TYPE_MAP = {
  PORT_SCAN: 'PORT_SCAN',
  BRUTE_FORCE: 'BRUTE_FORCE',
  HIGH_VOLUME: 'DOS',
  SUSPICIOUS: 'SUSPICIOUS'
};

const RAW_TO_BACKEND = {
  port_scan: 'PORT_SCAN',
  brute_force: 'BRUTE_FORCE',
  high_volume: 'DOS',
  suspicious_activity: 'SUSPICIOUS'
};

const BUCKET_MS = 10 * 60 * 1000;

const iso = (v) => new Date(v).toISOString();

const firstIp = (list) =>
  (list || []).find((x) => IPV4.test(x)) || null;

function toBackendAlert(a, fallbackType) {
  const ev = a.evidence || {};

  const out = {
    alert_id: a.alert_id,
    source: a.source,
    detected_at: iso(a.timestamp),
    attack_type:
      RAW_TO_BACKEND[String(a.raw_type).toLowerCase()] || fallbackType,
    rule_id: a.rule_id || null,
    rule_name: a.description || ev.wazuh_rule_description || null,
    source_ip: a.src_ip,
    destination_ip: firstIp(a.dst_ips),
    destination_port:
      (a.dst_ports || []).length === 1 ? a.dst_ports[0] : null,
    protocol: a.protocol ? String(a.protocol).toUpperCase() : null,
    confidence:
      typeof a.detection_confidence === 'number'
        ? Math.max(0, Math.min(1, a.detection_confidence))
        : null,
    metrics: {
      event_count: a.event_count,
      failed_auths: a.failed_auths,
      distinct_ports: a.distinct_ports,
      packets: a.packets,
      window_seconds: a.window_seconds
    }
  };

  if (a.source === 'wazuh') {
    out.wazuh_level = Number.isInteger(ev.wazuh_rule_level)
      ? ev.wazuh_rule_level
      : null;
    out.agent_id = ev.agent_id
      ? String(ev.agent_id).slice(0, 20)
      : null;
    out.agent_name = ev.agent_name || null;
    out.groups = Array.isArray(ev.groups) ? ev.groups : [];
    out.full_log = ev.full_log || null;
  }

  return out;
}

function toBackendEvidence(alerts) {
  const seen = new Set();
  const list = [];

  for (const a of alerts) {
    const ev = a.evidence || {};
    let ref = null;
    let type = 'OTHER';

    if (ev.pcap_file || ev.pcap) {
      ref = String(ev.pcap_file || ev.pcap);
      type = 'PCAP';
    } else if (a.source === 'wazuh') {
      ref =
        'wazuh:' +
        (ev.agent_name || ev.agent_id || 'agent') +
        ':rule-' +
        a.rule_id +
        ':' +
        a.alert_id;
      type = 'LOG';
    }

    if (!ref || seen.has(ref)) continue;

    seen.add(ref);

    list.push({
      type,
      reference: ref.slice(0, 300),
      captured_at: iso(a.timestamp)
    });
  }

  return list;
}

function toBackendIncident(
  inc,
  evidenceAlerts,
  simulationRunId = null
) {
  const type = TYPE_MAP[inc.attack_type] || 'SUSPICIOUS';

  const alerts = (evidenceAlerts || []).map((a) =>
    toBackendAlert(a, type)
  );

  const sm = inc.summary || {};
  const ports = sm.ports || [];

  const score = Math.max(
    0,
    Math.min(100, Number(inc.risk_score) || 0)
  );

  const first = Date.parse(inc.first_seen);

  const mainRule =
    (
      evidenceAlerts.find(
        (a) =>
          RAW_TO_BACKEND[String(a.raw_type).toLowerCase()] === type
      ) ||
      evidenceAlerts[0] ||
      {}
    ).rule_id;

  return {
    schema_version: '1.0',

    // A unique run ID prevents separate demo executions
    // from being merged into the same backend incident.
    correlation_key:
      inc.src_ip +
      '|' +
      type +
      '|' +
      Math.floor(first / BUCKET_MS) +
      (simulationRunId ? '|SIM-' + simulationRunId : ''),

    detected_at: iso(inc.first_seen),
    attack_type: type,
    risk_score: score,
    detection_rule: String(mainRule || 'M3-' + type).slice(0, 200),
    source_ip: inc.src_ip,
    destination_ip: firstIp(sm.targets),
    destination_port: ports.length === 1 ? ports[0] : null,
    protocol: 'TCP',

    confidence:
      typeof sm.confidence === 'number'
        ? Math.max(0, Math.min(1, sm.confidence))
        : null,

    metrics: {
      distinct_ports: sm.portCount,
      attempts: sm.attempts,
      failed_auths: sm.failedAuths,
      packets: sm.packets,
      duration_sec: Math.round(sm.durationSec || 0),
      ports_targeted: ports.slice(0, 50)
    },

    score_breakdown: {
      member3_incident_id: inc.incident_id,
      band: inc.risk_band,
      factors: inc.factors,
      bonus: inc.bonus,
      correlated: inc.correlated,
      sources: inc.sources,
      also_matched: inc.also_matched
    },

    alerts,
    evidence: toBackendEvidence(evidenceAlerts || []),

    recommended_response:
      score >= 81
        ? 'BLOCK_IP'
        : score >= 61
          ? 'MARK_SUSPICIOUS'
          : 'NONE'
  };
}

function toActiveResponses(responses, timeoutSec) {
  return responses
    .filter(
      (r) => r.action === 'block' && IPV4.test(r.source_ip)
    )
    .map((r) => ({
      agent_id: String(r.agent_id || '001'),
      srcip: r.source_ip,
      command: 'firewall-drop',
      status:
        r.status === 'completed' ? 'EXECUTED' : 'FAILED',
      timeout_sec: timeoutSec || 600,
      at: iso(r.timestamp),
      message:
        'Reported by Member 2 (' +
        (r.agent_name || 'agent') +
        ', ' +
        r.response_id +
        ')'
    }));
}

function toAgents(wazuhAlerts) {
  const map = new Map();

  for (const a of wazuhAlerts) {
    const ev = a.evidence || {};

    if (!ev.agent_id || map.has(ev.agent_id)) continue;

    map.set(ev.agent_id, {
      agent_id: String(ev.agent_id),
      name: ev.agent_name || 'agent-' + ev.agent_id,
      ip: IPV4.test(a.target) ? a.target : undefined,
      status: 'ACTIVE',
      last_keepalive: iso(a.timestamp),
      group: 'ids_project'
    });
  }

  return [...map.values()];
}

async function bridge(opts) {
  const o = opts || {};

  const m3 = o.analyticsUrl || URLS.analytics;
  const m4 = o.backendUrl || URLS.backend;

  const m3h = process.env.API_KEY
    ? { 'x-api-key': process.env.API_KEY }
    : {};

  const m4h = {
    'X-Ingest-Key': o.ingestKey || URLS.ingestKey
  };

  const out = {
    incidents: [],
    errors: [],
    agents: null,
    active_responses: []
  };

  // Unique ID for every simulated pipeline execution.
  const simulationRunId = o.simulated
    ? Date.now().toString(36) +
      '-' +
      process.pid.toString(36) +
      '-' +
      Math.random().toString(36).slice(2, 8)
    : null;

  const list = await http('GET', m3 + '/incidents', {
    headers: m3h
  });

  if (!list.ok || !Array.isArray(list.json)) {
    throw new Error(
      'Cannot read Member 3 incidents (HTTP ' + list.status + ')'
    );
  }

  for (const inc of list.json) {
    const full = await http(
      'GET',
      m3 + '/incidents/' + encodeURIComponent(inc.incident_id),
      { headers: m3h }
    );

    const body = toBackendIncident(
      full.json || inc,
      (full.json && full.json.evidence) || [],
      simulationRunId
    );

    const r = await http(
      'POST',
      m4 + '/ingest/incidents',
      {
        headers: m4h,
        body
      }
    );

    if (!r.ok) {
      out.errors.push({
        incident: inc.incident_id,
        status: r.status,
        detail:
          (r.json && r.json.errors) || r.text.slice(0, 200)
      });
      continue;
    }

    out.incidents.push({
      src: inc.src_ip,
      type: body.attack_type,
      score: body.risk_score,
      code: r.json.incident && r.json.incident.code,
      created: r.json.created,
      auto_response: r.json.auto_response || null
    });
  }

  const wazuhFile = o.wazuh ||
    firstExisting(
      o.simulated
        ? [PATHS.m2Sim]
        : [PATHS.m2Real, PATHS.m2Sim]
    );

  const respFile = o.responses ||
    firstExisting(
      o.simulated
        ? [PATHS.m2SimResponses]
        : [PATHS.m2RealResponses, PATHS.m2SimResponses]
    );

  if (wazuhFile && fs.existsSync(wazuhFile)) {
    const agents = toAgents(readJsonl(wazuhFile));

    if (agents.length) {
      out.agents = (
        await http(
          'POST',
          m4 + '/ingest/wazuh/agents',
          {
            headers: m4h,
            body: { agents }
          }
        )
      ).json;
    }
  }

  if (respFile && fs.existsSync(respFile)) {
    for (const ar of toActiveResponses(readJsonl(respFile))) {
      const r = await http(
        'POST',
        m4 + '/ingest/wazuh/active-responses',
        {
          headers: m4h,
          body: ar
        }
      );

      out.active_responses.push({
        srcip: ar.srcip,
        status: r.status,
        matched: r.json && r.json.matched
      });
    }
  }

  return out;
}

module.exports = {
  toBackendIncident,
  toBackendAlert,
  toBackendEvidence,
  toActiveResponses,
  toAgents,
  bridge
};

if (require.main === module) {
  bridge({
    simulated: process.argv.includes('--simulated')
  })
    .then((s) => {
      s.incidents.forEach((i) =>
        say.ok(
          i.src +
          ' ' +
          i.type +
          ' score ' +
          i.score +
          ' -> backend ' +
          i.code +
          (i.auto_response
            ? ' | auto-response: ' +
              JSON.stringify(i.auto_response)
            : '')
        )
      );

      s.errors.forEach((e) =>
        say.bad(
          'incident ' +
          e.incident +
          ' rejected by backend (HTTP ' +
          e.status +
          '): ' +
          JSON.stringify(e.detail)
        )
      );

      say.info(
        'Wazuh agents: ' +
        JSON.stringify(s.agents) +
        ' | active responses sent: ' +
        s.active_responses.length
      );

      process.exit(s.errors.length ? 1 : 0);
    })
    .catch((e) => {
      say.bad(
        e.message +
        '\n  (Are Member 3 on :3000 and Member 4 on :4000 running?)'
      );
      process.exit(1);
    });
}

