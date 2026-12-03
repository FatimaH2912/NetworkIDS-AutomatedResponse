// Browser-only backend for the Vercel demo: the shared services run against an
// in-memory store seeded with demo data. Permissions are enforced by the same
// shared code the Express API uses. Data resets when the page reloads.
import { buildSeed, DEMO_USERS, DEMO_PASSWORD } from '@shared/seed.js';
import { createMemoryStore } from '@shared/memoryStore.js';
import { createServices } from '@shared/services.js';
import { permissionsFor } from '@shared/rbac.js';

export { DEMO_USERS, DEMO_PASSWORD };

export function createDemoBackend({ sessionStore, ApiError }) {
  const store = createMemoryStore(buildSeed(new Date()));
  const passwords = new Map(DEMO_USERS.map((u) => [u.email, DEMO_PASSWORD]));
  const services = createServices({
    store,
    config: { responseMode: 'simulate' },
    auth: {
      // Demo mode has no email or invite links: new people sign in with the demo password.
      async createUser({ name, email, password, role }) {
        passwords.set(email, password || DEMO_PASSWORD);
        return { user: await store.insert('users', { name, email, role, last_login_at: null }) };
      },
      async inviteLink() {
        return {};
      },
    },
  });

  const delay = (ms = 140) => new Promise((r) => setTimeout(r, ms));
  async function actor() {
    const s = sessionStore.get();
    const user = s?.user ? await store.get('users', s.user.id) : null;
    if (!user) throw new ApiError(401, 'Your session has ended. Sign in again.');
    return { id: user.id, name: user.name, email: user.email, role: user.role };
  }
  const run = (fn) => async (...args) => {
    await delay();
    try {
      return await fn(await actor(), ...args);
    } catch (e) {
      if (e instanceof ApiError) throw e;
      throw new ApiError(e.status || 500, e.message, e.errors);
    }
  };

  let simCount = 0;
  return {
    async login(email, password) {
      await delay(250);
      const user = (await store.list('users', { email: String(email).toLowerCase().trim() }))[0];
      if (!user || passwords.get(user.email) !== password) {
        await services.audit(null, 'USER_LOGIN_FAILED', email, 'FAILURE');
        throw new ApiError(401, 'Invalid email or password.');
      }
      await store.update('users', user.id, { last_login_at: new Date().toISOString() });
      await services.audit(user, 'USER_LOGIN', user.email, 'SUCCESS');
      const full = { ...user, permissions: permissionsFor(user.role) };
      sessionStore.set({ access_token: 'demo', user: full });
      return full;
    },
    async logout() {
      const a = await actor().catch(() => null);
      if (a) await services.audit(a, 'USER_LOGOUT', a.email, 'SUCCESS');
      sessionStore.clear();
    },
    me: run(async (a) => ({ ...a, permissions: permissionsFor(a.role) })),
    // Demo mode has no mail server: the request is accepted and logged, but no email goes out.
    async forgotPassword(email) {
      await delay(400);
      await services.audit(null, 'PASSWORD_RESET_REQUESTED', String(email).toLowerCase().trim(), 'SUCCESS');
      return { message: 'If that email has an account, a link to reset the password is on its way.', demo: true };
    },
    async resetPassword() {
      await delay(300);
      throw new ApiError(400, 'This reset link is invalid or has expired. Request a new one.');
    },
    overview: run((a) => services.overview(a)),
    analytics: run((a, q) => services.analytics(a, q)),
    incidents: run((a, q) => services.listIncidents(a, q)),
    incident: run((a, id) => services.getIncident(a, Number(id))),
    evidence: run((a, id) => services.getEvidence(a, Number(id))),
    setStatus: run((a, id, body) => services.changeStatus(a, Number(id), body)),
    blocklist: run((a, q) => services.listBlocklist(a, q)),
    responses: run((a) => services.listResponses(a)),
    watchlist: run((a) => services.listWatchlist(a)),
    block: run((a, body) => services.blockIp(a, body)),
    unblock: run((a, id) => services.unblockIp(a, Number(id))),
    markSuspicious: run((a, body) => services.markSuspicious(a, body)),
    report: run((a, q) => services.report(a, q)),
    rules: run((a) => services.listRules(a)),
    updateRule: run((a, id, body) => services.updateRule(a, Number(id), body)),
    users: run((a) => services.listUsers(a)),
    createUser: run((a, body) => services.createUser(a, body)),
    resendInvite: run((a, id) => services.resendInvite(a, id)),
    setRole: run((a, id, role) => services.changeRole(a, id, { role })),
    audit: run((a, q) => services.listAudit(a, q)),
    wazuhOverview: run((a) => services.wazuhOverview(a)),
    wazuhAlerts: run((a, q) => services.listWazuhAlerts(a, q)),

    // Demo only: plays the role of Members 1-3 by sending a scored incident through
    // the same ingest logic the real pipeline uses (/api/ingest/incidents).
    simulate: run(async (a, kind) => {
      simCount += 1;
      const now = new Date().toISOString();
      const ip = `192.168.56.${150 + (simCount % 60)}`;
      const s = {
        PORT_SCAN: { risk: 86, rule: 'NET_PORT_SCAN', port: null, metrics: { distinct_ports: 35, ports_targeted: [21, 22, 23, 25, 53, 80, 110, 443, 8080], duration_sec: 8, packet_count: 70 } },
        BRUTE_FORCE: { risk: 88, rule: 'NET_BRUTE_FORCE', port: 22, metrics: { attempts: 120, failed_logins: 117, duration_sec: 55, service: 'ssh' } },
        DOS: { risk: 79, rule: 'NET_HIGH_VOLUME', port: 80, metrics: { packets_per_sec: 5000, packet_count: 120000, duration_sec: 24 } },
        SUSPICIOUS: { risk: 38, rule: 'NET_REPEATED_CONN', port: 3306, metrics: { connections: 64, failed_connections: 40 } },
      }[kind];
      const alerts = [{ alert_id: `sim-net-${simCount}`, source: 'network', detected_at: now, attack_type: kind, rule_id: s.rule, source_ip: ip, destination_ip: '192.168.56.20', destination_port: s.port, protocol: 'TCP', confidence: 0.9, metrics: s.metrics }];
      // A brute force also shows up in the target's sshd log, so Wazuh reports it too (a correlated incident).
      if (kind === 'BRUTE_FORCE') {
        alerts.push({
          alert_id: `${Math.floor(Date.now() / 1000)}.sim${simCount}`, source: 'wazuh', detected_at: now, attack_type: kind,
          rule_id: '5763', rule_name: 'sshd: brute force trying to get access to the system. Authentication failed.', wazuh_level: 10,
          agent_id: '001', agent_name: 'ubuntu-target-01', groups: ['sshd', 'authentication_failures'],
          source_ip: ip, destination_ip: '192.168.56.20', destination_port: 22,
          full_log: `ubuntu-target-01 sshd[4242]: Failed password for invalid user admin from ${ip} port 51514 ssh2`,
        });
      }
      return services.ingestIncident({
        schema_version: '1.0', correlation_key: `${ip}|${kind}|sim${simCount}`, detected_at: now, attack_type: kind, risk_score: s.risk,
        detection_rule: s.rule, confidence: 0.9, source_ip: ip, destination_ip: '192.168.56.20', destination_port: s.port, protocol: 'TCP',
        recommended_response: s.risk >= 81 ? 'BLOCK_IP' : s.risk >= 61 ? 'MARK_SUSPICIOUS' : 'NONE', metrics: s.metrics, alerts,
        evidence: [{ type: 'PCAP', reference: `pcaps/sim_${simCount}.pcap` }],
      });
    }),
  };
}
