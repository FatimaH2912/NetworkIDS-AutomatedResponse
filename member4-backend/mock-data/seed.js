// Deterministic mock data for demo / development. Timestamps are relative to `now`
// so the dashboard always looks "live". All IPs are in the isolated test network
// 192.168.56.0/24 (VirtualBox host-only), matching the proposal's controlled environment.
import { severityFor } from '../src/services/constants.js';

export const DEMO_USERS = [
  { id: 1, name: 'Ayesha Admin', email: 'admin@ids.lab', role: 'ADMIN' },
  { id: 2, name: 'Ali Analyst', email: 'analyst@ids.lab', role: 'ANALYST' },
  { id: 3, name: 'Sara Analyst', email: 'sara@ids.lab', role: 'ANALYST' },
  { id: 4, name: 'Vik Viewer', email: 'viewer@ids.lab', role: 'VIEWER' },
];
// Demo-only password for the seeded accounts in mock mode. Never used with Supabase.
export const DEMO_PASSWORD = 'LabDemo#2026';

function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const ATTACKERS = ['192.168.56.101', '192.168.56.102', '192.168.56.105', '192.168.56.110', '192.168.56.113', '192.168.56.117', '192.168.56.121', '192.168.56.130'];
const TARGETS = [
  { ip: '192.168.56.20', host: 'ubuntu-target-01', agent_id: '001', os: 'Ubuntu 22.04 LTS' },
  { ip: '192.168.56.21', host: 'win-target-02', agent_id: '002', os: 'Windows 10 Pro' },
  { ip: '192.168.56.22', host: 'web-server-03', agent_id: '003', os: 'Ubuntu 22.04 LTS' },
  { ip: '192.168.56.23', host: 'db-server-04', agent_id: '004', os: 'Debian 12' },
];
// db-server-04's agent stopped reporting this many hours ago (shows a disconnected agent).
const DB_AGENT_DOWN_HOURS = 3;

// Wazuh rules the demo alerts use. 5760, 5763, 60122 and 60204 are Wazuh's built-in sshd and
// Windows logon rules. The 1001xx-1004xx ids stand in for Member 2's custom rules (Wazuh keeps
// 100000 and up for local rules); swap in the real ids once they exist.
const WAZUH_RULES = {
  ssh_fail: { id: '5760', level: 5, name: 'sshd: authentication failed.', groups: ['sshd', 'authentication_failed'] },
  ssh_brute: { id: '5763', level: 10, name: 'sshd: brute force trying to get access to the system. Authentication failed.', groups: ['sshd', 'authentication_failures'] },
  win_fail: { id: '60122', level: 5, name: 'Logon failure - Unknown user or bad password.', groups: ['windows', 'authentication_failed'] },
  win_brute: { id: '60204', level: 10, name: 'Multiple Windows logon failures.', groups: ['windows', 'authentication_failures'] },
  ftp_brute: { id: '100210', level: 10, name: 'FTP brute force: repeated failed logins (custom rule).', groups: ['ftp', 'authentication_failures', 'local'] },
  port_scan: { id: '100110', level: 10, name: 'Port scan: connections to many closed ports (custom rule).', groups: ['firewall', 'recon', 'local'] },
  high_volume: { id: '100310', level: 12, name: 'High request rate to web service, possible DoS (custom rule).', groups: ['web', 'dos', 'local'] },
  repeated_conn: { id: '100410', level: 7, name: 'Repeated short-lived connections to one service (custom rule).', groups: ['firewall', 'local'] },
};
// Everyday host events that never become incidents (they fill the Wazuh alert feed).
const WAZUH_NOISE = [
  { id: '5715', level: 3, name: 'sshd: authentication success.', groups: ['sshd', 'authentication_success'], w: 0.3 },
  { id: '5501', level: 3, name: 'PAM: Login session opened.', groups: ['pam', 'authentication_success'], w: 0.25 },
  { id: '5502', level: 3, name: 'PAM: Login session closed.', groups: ['pam'], w: 0.2 },
  { id: '550', level: 7, name: 'Integrity checksum changed.', groups: ['ossec', 'syscheck'], w: 0.13 },
  { id: '510', level: 7, name: 'Host-based anomaly detection event (rootcheck).', groups: ['ossec', 'rootcheck'], w: 0.08 },
  { id: '2502', level: 10, name: 'syslog: User missed the password more than one time.', groups: ['syslog', 'authentication_failed'], w: 0.04 },
];
const ADMIN_WORKSTATION = '192.168.56.10';

const syslogTime = (ms) => {
  const d = new Date(ms);
  return `${d.toLocaleString('en-US', { month: 'short', timeZone: 'UTC' })} ${String(d.getUTCDate()).padStart(2, ' ')} ${d.toISOString().slice(11, 19)}`;
};
const SCAN_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 5900, 8080, 8443];

const RULES = [
  { id: 1, key: 'NET_PORT_SCAN', name: 'Port scan', attack_type: 'PORT_SCAN', description: 'One source contacts more than N distinct destination ports on a host within the window.', enabled: true, threshold: 15, window_seconds: 10, params: { min_syn_ratio: 0.7 } },
  { id: 2, key: 'NET_BRUTE_FORCE', name: 'Brute force', attack_type: 'BRUTE_FORCE', description: 'Repeated connection attempts from one source to an authentication service (22, 3389, 21) within the window.', enabled: true, threshold: 10, window_seconds: 60, params: { services: [21, 22, 3389] } },
  { id: 3, key: 'NET_HIGH_VOLUME', name: 'High volume / DoS', attack_type: 'DOS', description: 'Packet rate from one source exceeds N packets/second, sustained for the window.', enabled: true, threshold: 2000, window_seconds: 5, params: { metric: 'packets_per_sec' } },
  { id: 4, key: 'NET_REPEATED_CONN', name: 'Suspicious repeated connections', attack_type: 'SUSPICIOUS', description: 'More than N short-lived or failed connections to the same destination within the window.', enabled: true, threshold: 40, window_seconds: 120, params: { max_flow_duration_sec: 1 } },
];

export function buildSeed(now = new Date()) {
  const r = rng(353);
  const pick = (arr) => arr[Math.floor(r() * arr.length)];
  const int = (a, b) => a + Math.floor(r() * (b - a + 1));
  const T = now.getTime();
  const HOUR = 3600000;
  const isoAt = (ms) => new Date(ms).toISOString();

  const users = DEMO_USERS.map((u, i) => ({ ...u, created_at: isoAt(T - (40 - i) * 24 * HOUR), last_login_at: isoAt(T - int(1, 30) * HOUR) }));
  // Clean live-Wazuh demo: preserve demo login accounts and rule definitions, but no fabricated history.
  // `process` only exists in Node: the dashboard's demo mode runs this same file in the browser.
  if (typeof process !== 'undefined' && process.env?.CLEAN_LIVE_DEMO === 'true') {
    const nowIso = isoAt(T);
    return {
      users,
      incidents: [], alerts: [], evidence: [], incident_events: [], responses: [],
      blocklist: [], watchlist: [], audit_logs: [], network_events: [], traffic_stats: [],
      detection_rules: RULES.map((x) => ({ ...x, updated_at: nowIso, updated_by: 'setup', created_at: nowIso })),
      wazuh_agents: [], wazuh_active_responses: [],
    };
  }
  const incidents = []; const alerts = []; const evidence = []; const events = []; const responses = [];
  const blocklist = []; const watchlist = []; const audit = []; const network_events = [];
  const wazuh_active_responses = [];
  let alertSeq = 1;
  let wazuhSeq = 1;
  const agentDownAt = T - DB_AGENT_DOWN_HOURS * HOUR;
  const agentUp = (tgt, ms) => tgt.agent_id !== '004' || ms < agentDownAt;

  // A Wazuh alert as Member 2's ingestion service would send it (source = "wazuh").
  const wazuhAlert = (rule, { at, incident_id = null, attack_type = null, src = null, tgt, port = null, log }) => ({
    id: alertSeq++, incident_id, alert_id: `${Math.floor(at / 1000)}.${wazuhSeq++}`, source: 'wazuh', detected_at: isoAt(at),
    attack_type, rule_id: rule.id, rule_name: rule.name, wazuh_level: rule.level, groups: rule.groups,
    agent_id: tgt.agent_id, agent_name: tgt.host, source_ip: src, destination_ip: tgt.ip, destination_port: port,
    protocol: null, confidence: null, metrics: {}, full_log: log, created_at: isoAt(at + 2000),
  });

  const typeWeights = [['PORT_SCAN', 0.32], ['BRUTE_FORCE', 0.3], ['DOS', 0.14], ['SUSPICIOUS', 0.24]];
  const pickType = () => { let x = r(); for (const [t, w] of typeWeights) { if ((x -= w) < 0) return t; } return 'SUSPICIOUS'; };

  const N = 74;
  for (let n = 0; n < N; n++) {
    // more incidents recently, spread over 14 days
    const ageH = Math.pow(r(), 1.35) * 14 * 24;
    const detected = T - ageH * HOUR - int(0, 3599) * 1000;
    const type = pickType();
    const src = pick(ATTACKERS);
    const tgt = pick(TARGETS);
    let metrics; let rule; let dport; let proto = 'TCP'; let score;

    if (type === 'PORT_SCAN') {
      const ports = [...SCAN_PORTS].sort(() => r() - 0.5).slice(0, int(12, 20)).sort((a, b) => a - b);
      const extra = int(0, 40);
      metrics = { ports_targeted: ports, distinct_ports: ports.length + extra, packet_count: (ports.length + extra) * int(2, 4), duration_sec: int(3, 25), affected_hosts: int(1, 2) };
      rule = 'NET_PORT_SCAN'; dport = null;
      score = Math.min(100, 30 + Math.round(metrics.distinct_ports * 0.95) + (metrics.affected_hosts - 1) * 8 + int(-8, 5));
    } else if (type === 'BRUTE_FORCE') {
      dport = pick([22, 22, 22, 3389, 21]);
      metrics = { attempts: int(12, 160), failed_logins: 0, duration_sec: int(20, 300), service: dport === 22 ? 'ssh' : dport === 3389 ? 'rdp' : 'ftp', affected_hosts: 1 };
      metrics.failed_logins = Math.round(metrics.attempts * (0.85 + r() * 0.15));
      rule = 'NET_BRUTE_FORCE';
      score = Math.min(100, 28 + Math.round(Math.log2(metrics.attempts) * 7) + int(-8, 6));
    } else if (type === 'DOS') {
      dport = pick([80, 443, 80]); proto = r() < 0.3 ? 'UDP' : 'TCP';
      const pps = int(2200, 9000);
      metrics = { packets_per_sec: pps, packet_count: pps * int(8, 40), bytes: pps * int(8, 40) * int(60, 900), duration_sec: int(8, 40), affected_hosts: 1 };
      rule = 'NET_HIGH_VOLUME';
      score = Math.min(100, 46 + Math.round(pps / 230) + int(-6, 4));
    } else {
      dport = pick([445, 3306, 5432, 8080, 23, 139]);
      metrics = { connections: int(40, 220), failed_connections: int(20, 120), avg_flow_duration_sec: +(r() * 0.8).toFixed(2), affected_hosts: int(1, 3) };
      rule = 'NET_REPEATED_CONN';
      score = Math.min(100, 6 + Math.round(metrics.connections / 8) + int(-5, 8));
    }
    score = Math.max(8, score);

    const ageDays = ageH / 24;
    let status;
    const x = r();
    if (ageDays > 3) status = x < 0.68 ? 'RESOLVED' : x < 0.86 ? 'FALSE_POSITIVE' : 'CONTAINED';
    else if (ageDays > 1) status = x < 0.35 ? 'RESOLVED' : x < 0.55 ? 'CONTAINED' : x < 0.8 ? 'INVESTIGATING' : x < 0.9 ? 'FALSE_POSITIVE' : 'NEW';
    else status = x < 0.45 ? 'NEW' : x < 0.75 ? 'INVESTIGATING' : 'CONTAINED';
    if (score >= 81 && status === 'NEW') status = 'CONTAINED'; // auto-blocked

    const id = n + 1;
    const code = `INC-${String(id).padStart(4, '0')}`;
    const detected_at = isoAt(detected);
    const inc = {
      id, code, correlation_key: `${src}|${type}|${Math.floor(detected / (10 * 60000))}`,
      detected_at, last_seen_at: isoAt(detected + (metrics.duration_sec || 30) * 1000),
      created_at: isoAt(detected + int(1, 4) * 1000), updated_at: detected_at,
      source_ip: src, destination_ip: tgt.ip, source_port: int(32768, 60999), destination_port: dport, protocol: proto,
      attack_type: type, risk_score: score, severity: severityFor(score), status,
      detection_rule: rule, confidence: +(0.6 + r() * 0.38).toFixed(2), metrics,
      score_breakdown: { base: { PORT_SCAN: 30, BRUTE_FORCE: 28, DOS: 46, SUSPICIOUS: 6 }[type], volume: score - ({ PORT_SCAN: 30, BRUTE_FORCE: 28, DOS: 46, SUSPICIOUS: 6 }[type]) },
      recommended_response: score >= 81 ? 'BLOCK_IP' : score >= 61 ? 'MARK_SUSPICIOUS' : 'NONE',
      response_taken: null, assigned_to: null, network_event_id: null, closed_at: null,
    };
    incidents.push(inc);

    // Which detectors saw it. Brute force shows up in host logs most often, so Wazuh
    // catches most of those; scans and floods are mostly network-only.
    const roll = r();
    const covered = agentUp(tgt, detected);
    const pWazuh = { BRUTE_FORCE: 0.78, PORT_SCAN: 0.28, DOS: 0.22, SUSPICIOUS: 0.35 }[type];
    const pOnly = { BRUTE_FORCE: 0.16, PORT_SCAN: 0, DOS: 0, SUSPICIOUS: 0.08 }[type];
    const sources = !covered || roll >= pWazuh ? ['network'] : roll < pOnly ? ['wazuh'] : ['network', 'wazuh'];
    inc.sources = sources;

    if (sources.includes('wazuh')) {
      const port = dport ?? 22;
      let rules; let log;
      const sl = syslogTime(detected);
      if (type === 'BRUTE_FORCE' && dport === 3389) {
        rules = [WAZUH_RULES.win_fail, WAZUH_RULES.win_brute];
        log = `An account failed to log on. Account Name: administrator. Failure Reason: Unknown user name or bad password. Source Network Address: ${src}. Logon Type: 10`;
      } else if (type === 'BRUTE_FORCE' && dport === 21) {
        rules = [WAZUH_RULES.ftp_brute];
        log = `${sl} ${tgt.host} vsftpd[1874]: [ftpuser] FAIL LOGIN: Client "${src}"`;
      } else if (type === 'BRUTE_FORCE') {
        rules = [WAZUH_RULES.ssh_fail, WAZUH_RULES.ssh_brute];
        log = `${sl} ${tgt.host} sshd[${int(1000, 9999)}]: Failed password for invalid user admin from ${src} port ${inc.source_port} ssh2`;
      } else if (type === 'PORT_SCAN') {
        rules = [WAZUH_RULES.port_scan];
        log = `${sl} ${tgt.host} kernel: [UFW BLOCK] IN=eth0 SRC=${src} DST=${tgt.ip} PROTO=TCP SPT=${inc.source_port} DPT=${metrics.ports_targeted[0]} SYN`;
      } else if (type === 'DOS') {
        rules = [WAZUH_RULES.high_volume];
        log = `${src} - - [${new Date(detected).toISOString()}] "GET / HTTP/1.1" 503 197 "-" "python-requests/2.31"`;
      } else {
        rules = [WAZUH_RULES.repeated_conn];
        log = `${sl} ${tgt.host} kernel: [UFW BLOCK] IN=eth0 SRC=${src} DST=${tgt.ip} PROTO=TCP DPT=${port} RST`;
      }
      rules.forEach((rule, k) => alerts.push(wazuhAlert(rule, { at: detected + (k + 1) * int(2, 20) * 1000, incident_id: id, attack_type: type, src, tgt, port, log })));
    }
    if (sources[0] === 'wazuh') inc.detection_rule = `WAZUH_${alerts[alerts.length - 1].rule_id}`;

    // alert raised by the rule engine (network sensor)
    if (sources.includes('network')) alerts.push({
      id: alertSeq, incident_id: id, alert_id: `net-${String(alertSeq++).padStart(5, '0')}`, source: 'network', detected_at,
      attack_type: type, rule_id: rule, rule_name: RULES.find((x2) => x2.key === rule)?.name,
      source_ip: src, destination_ip: tgt.ip, destination_port: dport, protocol: proto, confidence: inc.confidence, metrics, created_at: inc.created_at,
    });

    if (sources.includes('network')) network_events.push({ id, at: detected_at, source_ip: src, destination_ip: tgt.ip, source_port: inc.source_port, destination_port: dport, protocol: proto, packet_count: metrics.packet_count ?? metrics.attempts ?? metrics.connections, traffic_volume: metrics.bytes ?? null, flow_duration: metrics.duration_sec ?? null, incident_id: id, created_at: detected_at });
    inc.network_event_id = sources.includes('network') ? id : null;
    if (!sources.includes('network')) evidence.push({ id: evidence.length + 1, incident_id: id, type: 'LOG', reference: `wazuh/alerts/incident_${String(id).padStart(4, '0')}.json`, sha256: null, size_bytes: int(2, 40) * 1024, captured_at: detected_at, status: 'AVAILABLE', created_at: detected_at });
    else evidence.push({ id: evidence.length + 1, incident_id: id, type: 'PCAP', reference: `pcaps/incident_${String(id).padStart(4, '0')}.pcap`, sha256: Array.from({ length: 64 }, () => '0123456789abcdef'[int(0, 15)]).join(''), size_bytes: int(40, 4000) * 1024, captured_at: detected_at, status: ageDays > 10 ? 'ARCHIVED' : 'AVAILABLE', created_at: detected_at });

    // timeline, responses, blocklist, audit
    let t = detected + 5000;
    const ev = (type2, extra) => events.push({ id: events.length + 1, incident_id: id, at: isoAt(t), type: type2, ...extra });
    ev('CREATED', { actor: 'pipeline', to_status: 'NEW', note: rule });
    audit.push({ id: 0, at: isoAt(t), user_id: null, user_name: 'system', role: 'SYSTEM', action: 'INCIDENT_CREATED', target: code, result: 'SUCCESS', details: { attack_type: type, risk_score: score } });

    if (score >= 81) {
      t += int(1, 3) * 1000;
      const origin = 'AUTOMATED';
      const actorName = 'system';
      const respId = responses.length + 1;
      responses.push({ id: respId, incident_id: id, action: 'BLOCK_IP', target: src, origin, performed_by: null, performed_by_name: actorName, status: 'APPLIED', details: { duration_minutes: 720, reason: `Automated: ${type} risk ${score}` }, created_at: isoAt(t) });
      const expires = t + 720 * 60000;
      blocklist.push({ id: blocklist.length + 1, ip: src, incident_id: id, reason: `Automated: ${type} risk ${score}`, status: expires > T ? 'ACTIVE' : 'EXPIRED', origin, created_by: actorName, created_at: isoAt(t), applied_at: isoAt(t), expires_at: isoAt(expires), response_id: respId });
      ev('RESPONSE', { actor: actorName, note: `Source ${src} added to blocklist for 720 min (${origin.toLowerCase()})` });
      // Member 2's Wazuh Active Response drops the source on the targeted host.
      const up = agentUp(tgt, t);
      wazuh_active_responses.push({ id: wazuh_active_responses.length + 1, at: isoAt(t + 1500), command: 'firewall-drop', agent_id: tgt.agent_id, agent_name: tgt.host, srcip: src, timeout_sec: 720 * 60, status: up ? 'EXECUTED' : 'FAILED', message: up ? `iptables -I INPUT -s ${src} -j DROP` : 'Agent not connected', incident_id: id, response_id: respId, created_at: isoAt(t + 1500) });
      ev('STATUS_CHANGED', { actor: 'system', from_status: 'NEW', to_status: 'CONTAINED', note: 'Source IP blocked' });
      inc.response_taken = `Source IP blocked (${origin.toLowerCase()}, 720 min)`;
      audit.push({ id: 0, at: isoAt(t), user_id: null, user_name: actorName, role: 'SYSTEM', action: 'IP_BLOCKED', target: src, result: 'SUCCESS', details: { incident: code, origin } });
    } else if (score >= 61 && r() < 0.5) {
      t += 2000;
      responses.push({ id: responses.length + 1, incident_id: id, action: 'MARK_SUSPICIOUS', target: src, origin: 'AUTOMATED', performed_by: null, performed_by_name: 'system', status: 'APPLIED', details: {}, created_at: isoAt(t) });
      if (!watchlist.find((w) => w.ip === src)) watchlist.push({ id: watchlist.length + 1, ip: src, label: 'SUSPICIOUS', incident_id: id, created_by: 'system', created_at: isoAt(t) });
      ev('RESPONSE', { actor: 'system', note: `Source ${src} marked suspicious` });
      inc.response_taken = 'Source marked suspicious';
    }

    const analyst = pick(users.filter((u) => u.role !== 'VIEWER'));
    const step = (to, note) => {
      const from = inc._s || (inc.response_taken?.startsWith('Source IP blocked') ? 'CONTAINED' : 'NEW');
      if (from === to) return;
      t += int(5, 90) * 60000;
      if (t > T) t = T - int(1, 30) * 60000;
      ev('STATUS_CHANGED', { actor: analyst.name, from_status: from, to_status: to, note });
      audit.push({ id: 0, at: isoAt(t), user_id: analyst.id, user_name: analyst.name, role: analyst.role, action: 'INCIDENT_STATUS_CHANGED', target: code, result: 'SUCCESS', details: { from, to, note } });
      inc._s = to;
    };
    if (status !== 'NEW' && !(status === 'CONTAINED' && inc.response_taken?.startsWith('Source IP blocked'))) {
      step('INVESTIGATING', 'Reviewing evidence');
      inc.assigned_to = analyst.name;
      if (status === 'CONTAINED') step('CONTAINED', 'Source isolated at the switch');
      if (status === 'RESOLVED') step('RESOLVED', 'Confirmed test traffic; no further activity');
      if (status === 'FALSE_POSITIVE') step('FALSE_POSITIVE', 'Legitimate admin activity (scheduled backup / nmap inventory)');
    } else if (status === 'CONTAINED') {
      inc.assigned_to = r() < 0.5 ? analyst.name : null;
    }
    if (['RESOLVED', 'FALSE_POSITIVE'].includes(status)) inc.closed_at = isoAt(t);
    inc.updated_at = isoAt(Math.max(t, detected));
    delete inc._s;
  }

  // logins + a few admin actions
  for (let i = 0; i < 26; i++) {
    const u = pick(users);
    const ok = r() > 0.12;
    audit.push({ id: 0, at: isoAt(T - int(1, 14 * 24) * HOUR), user_id: ok ? u.id : null, user_name: ok ? u.name : u.email, role: ok ? u.role : null, action: ok ? 'USER_LOGIN' : 'USER_LOGIN_FAILED', target: u.email, result: ok ? 'SUCCESS' : 'FAILURE', details: null, ip: '10.3.14.' + int(10, 80) });
  }
  audit.push({ id: 0, at: isoAt(T - 9 * 24 * HOUR), user_id: 1, user_name: 'Ayesha Admin', role: 'ADMIN', action: 'RULE_MODIFIED', target: 'NET_PORT_SCAN', result: 'SUCCESS', details: { before: { threshold: 10 }, after: { threshold: 15 } } });
  audit.push({ id: 0, at: isoAt(T - 20 * 24 * HOUR), user_id: 1, user_name: 'Ayesha Admin', role: 'ADMIN', action: 'USER_ROLE_CHANGED', target: 'sara@ids.lab', result: 'SUCCESS', details: { from: 'VIEWER', to: 'ANALYST' } });
  audit.push({ id: 0, at: isoAt(T - 5 * HOUR), user_id: 4, user_name: 'Vik Viewer', role: 'VIEWER', action: 'ACCESS_DENIED', target: 'POST /api/responses/block', result: 'DENIED', details: { permission: 'responses:perform' } });
  audit.sort((a, b) => (a.at < b.at ? -1 : 1)).forEach((a, i) => { a.id = i + 1; a.created_at = a.at; });

  // hourly traffic for 7 days with a daily cycle and spikes during DoS incidents
  const traffic_stats = [];
  const startH = Math.floor(T / HOUR) * HOUR - 7 * 24 * HOUR;
  for (let h = startH, i = 1; h <= T; h += HOUR, i++) {
    const hr = new Date(h).getUTCHours();
    const pkt = Math.round(180000 * (0.55 + 0.45 * Math.sin(((hr - 4) / 24) * Math.PI * 2) ** 2) * (0.85 + r() * 0.3));
    const dos = incidents.filter((x) => x.attack_type === 'DOS' && Date.parse(x.detected_at) >= h && Date.parse(x.detected_at) < h + HOUR);
    const extra = dos.reduce((a, x) => a + (x.metrics.packet_count || 0), 0);
    traffic_stats.push({ id: i, bucket: isoAt(h), packets: pkt + extra, bytes: (pkt + extra) * int(420, 760), flows: Math.round(pkt / int(18, 30)), created_at: isoAt(h) });
  }

  // Everyday Wazuh events over the last 7 days.
  const pickNoise = () => { let x = r(); for (const n of WAZUH_NOISE) { if ((x -= n.w) < 0) return n; } return WAZUH_NOISE[0]; };
  for (let i = 0; i < 90; i++) {
    const tgt = pick(TARGETS);
    const at = T - Math.floor(r() * 7 * 24 * HOUR);
    if (!agentUp(tgt, at)) continue;
    const rule = pickNoise();
    const sl = syslogTime(at);
    const fromAdmin = ['5715', '5501', '2502'].includes(rule.id);
    const log = rule.id === '550' ? `File '/etc/${pick(['passwd', 'hosts', 'ssh/sshd_config', 'crontab'])}' checksum changed.`
      : rule.id === '510' ? `Trojaned version of file '/bin/${pick(['diff', 'ls', 'chown'])}' detected. Signature used: 'bash|^/bin/sh|file\\.h|proc\\.h' (Generic).`
      : `${sl} ${tgt.host} ${rule.id === '2502' ? `sshd[${int(1000, 9999)}]: error: maximum authentication attempts exceeded for labuser from ${ADMIN_WORKSTATION}` : rule.id === '5715' ? `sshd[${int(1000, 9999)}]: Accepted publickey for labuser from ${ADMIN_WORKSTATION} port ${int(40000, 60000)} ssh2` : `sshd[${int(1000, 9999)}]: pam_unix(sshd:session): session ${rule.id === '5501' ? 'opened' : 'closed'} for user labuser`}`;
    alerts.push(wazuhAlert(rule, { at, tgt, src: fromAdmin ? ADMIN_WORKSTATION : null, port: fromAdmin ? 22 : null, log }));
  }

  const wazuh_agents = TARGETS.map((x, i) => {
    const down = x.agent_id === '004';
    return { id: i + 1, agent_id: x.agent_id, name: x.host, ip: x.ip, os: x.os, version: 'v4.9.2', group: x.os.startsWith('Windows') ? 'windows-targets' : 'linux-targets', status: down ? 'DISCONNECTED' : 'ACTIVE', last_keepalive: isoAt(down ? agentDownAt : T - int(5, 50) * 1000), registered_at: isoAt(T - 30 * 24 * HOUR), created_at: isoAt(T - 30 * 24 * HOUR) };
  });

  const detection_rules = RULES.map((x) => ({ ...x, updated_at: isoAt(T - 9 * 24 * HOUR), updated_by: 'Ayesha Admin', created_at: isoAt(T - 30 * 24 * HOUR) }));

  return {
    users, incidents, alerts, evidence, incident_events: events, responses, blocklist, watchlist,
    audit_logs: audit, network_events, traffic_stats, detection_rules,
    wazuh_agents, wazuh_active_responses,
  };
}
