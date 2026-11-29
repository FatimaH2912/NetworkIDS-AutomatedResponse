// Simulates Member 3 posting a scored incident, so you can demo the full flow
// (incident created -> auto response -> dashboard + audit log) without the pipeline.
// Usage: npm run demo:ingest -- [port_scan|brute_force|dos|suspicious|hybrid]   (backend must be running)
// hybrid: a brute force seen by both the network sensor and the target's Wazuh agent.
import 'dotenv/config';

const API = process.env.API_URL || `http://localhost:${process.env.PORT || 4000}/api`;
const KEY = process.env.INGEST_API_KEY || 'dev-ingest-key';
const kind = (process.argv[2] || 'port_scan').toLowerCase();
const now = new Date().toISOString();
const attacker = `192.168.56.${140 + Math.floor(Math.random() * 50)}`;
const target = '192.168.56.20';
const id = Date.now().toString(36);

const net = (attack_type, metrics, extra = {}) => ({ alert_id: `net-${id}`, source: 'network', detected_at: now, attack_type, rule_id: extra.rule, rule_name: extra.name, source_ip: attacker, destination_ip: target, destination_port: extra.port ?? null, protocol: 'TCP', confidence: 0.9, metrics });

const samples = {
  port_scan: { attack_type: 'PORT_SCAN', risk_score: 84, detection_rule: 'NET_PORT_SCAN', destination_port: null, recommended_response: 'BLOCK_IP', metrics: { distinct_ports: 35, ports_targeted: [21, 22, 23, 25, 53, 80, 110, 443, 8080], duration_sec: 8, packet_count: 70 }, alerts: [net('PORT_SCAN', { distinct_ports: 35, duration_sec: 8 }, { rule: 'NET_PORT_SCAN', name: 'Port scan' })] },
  brute_force: { attack_type: 'BRUTE_FORCE', risk_score: 68, detection_rule: 'NET_BRUTE_FORCE', destination_port: 22, recommended_response: 'MARK_SUSPICIOUS', metrics: { attempts: 48, duration_sec: 40, service: 'ssh' }, alerts: [net('BRUTE_FORCE', { attempts: 48 }, { rule: 'NET_BRUTE_FORCE', name: 'Brute force', port: 22 })] },
  dos: { attack_type: 'DOS', risk_score: 79, detection_rule: 'NET_HIGH_VOLUME', destination_port: 80, recommended_response: 'BLOCK_IP', metrics: { packets_per_sec: 5000, packet_count: 120000, duration_sec: 24 }, alerts: [net('DOS', { packets_per_sec: 5000 }, { rule: 'NET_HIGH_VOLUME', name: 'High volume / DoS', port: 80 })] },
  suspicious: { attack_type: 'SUSPICIOUS', risk_score: 34, detection_rule: 'NET_REPEATED_CONN', destination_port: 3306, recommended_response: 'NONE', metrics: { connections: 64, failed_connections: 40 }, alerts: [net('SUSPICIOUS', { connections: 64 }, { rule: 'NET_REPEATED_CONN', name: 'Suspicious repeated connections', port: 3306 })] },
  hybrid: {
    attack_type: 'BRUTE_FORCE', risk_score: 88, detection_rule: 'NET_BRUTE_FORCE', destination_port: 22, recommended_response: 'BLOCK_IP',
    metrics: { attempts: 120, failed_logins: 117, duration_sec: 55, service: 'ssh' },
    alerts: [
      net('BRUTE_FORCE', { attempts: 120 }, { rule: 'NET_BRUTE_FORCE', name: 'Brute force', port: 22 }),
      { alert_id: `wz-${id}`, source: 'wazuh', detected_at: now, attack_type: 'BRUTE_FORCE', rule_id: '5763', rule_name: 'sshd: brute force trying to get access to the system. Authentication failed.',
        wazuh_level: 10, agent_id: '001', agent_name: 'ubuntu-target-01', groups: ['sshd', 'authentication_failures'],
        source_ip: attacker, destination_ip: target, destination_port: 22, full_log: `ubuntu-target-01 sshd[4242]: Failed password for invalid user admin from ${attacker} port 51514 ssh2` },
    ],
  },
};
const s = samples[kind];
if (!s) { console.error(`Unknown sample "${kind}". Use: ${Object.keys(samples).join(', ')}`); process.exit(1); }

const body = {
  schema_version: '1.0', correlation_key: `${attacker}|${s.attack_type}|${Math.floor(Date.now() / 600000)}`, detected_at: now,
  source_ip: attacker, destination_ip: target, protocol: 'TCP', confidence: 0.9,
  evidence: [{ type: 'PCAP', reference: `pcaps/demo_${id}.pcap` }],
  score_breakdown: { note: 'sample payload from send-sample-incident.js' },
  ...s,
};
const res = await fetch(`${API}/ingest/incidents`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Ingest-Key': KEY }, body: JSON.stringify(body) });
const out = await res.json();
console.log(res.status, JSON.stringify({ code: out.incident?.code, status: out.incident?.status, risk: out.incident?.risk_score, auto_response: out.auto_response, errors: out.errors }, null, 2));
