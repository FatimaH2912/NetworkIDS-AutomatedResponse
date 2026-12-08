// One API surface, two implementations:
//   api  -> HTTP calls to the Express backend (Member 4)
//   demo -> the same shared business logic running in the browser on mock data,
//           so the dashboard can be deployed and demonstrated on its own.
import { createDemoBackend } from '../mock-api/demo.js';

export class ApiError extends Error {
  constructor(status, message, errors) {
    super(message);
    this.status = status;
    this.errors = errors;
  }
}

// API mode talks to the backend at VITE_API_URL, or at /api on the same origin
// (Vercel, and `npm run dev` through Vite's proxy) when no URL is set.
export const DATA_MODE = import.meta.env.VITE_DATA_MODE || (import.meta.env.VITE_API_URL ? 'api' : 'demo');
const API_URL = (import.meta.env.VITE_API_URL || '/api').replace(/\/+$/, '');

const SESSION_KEY = 'ids.session';
// sessionStorage: the token is gone when the tab closes. (An httpOnly cookie would be
// stronger against XSS; noted as a future improvement in the README.)
export const sessionStore = {
  get: () => { try { return JSON.parse(sessionStorage.getItem(SESSION_KEY)); } catch { return null; } },
  set: (s) => { try { sessionStorage.setItem(SESSION_KEY, JSON.stringify(s)); } catch { /* storage unavailable */ } },
  clear: () => { try { sessionStorage.removeItem(SESSION_KEY); } catch { /* storage unavailable */ } },
};

const listeners = new Set();
export const onSessionExpired = (fn) => { listeners.add(fn); return () => listeners.delete(fn); };

function qs(params = {}) {
  const p = Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== '');
  return p.length ? `?${new URLSearchParams(p)}` : '';
}

function createHttpBackend() {
  async function call(method, path, body, retry = true) {
    const session = sessionStore.get();
    const res = await fetch(`${API_URL}${path}`, {
      method,
      headers: { 'Content-Type': 'application/json', ...(session?.access_token ? { Authorization: `Bearer ${session.access_token}` } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    }).catch(() => { throw new ApiError(0, `Can't reach the API at ${API_URL}. Check that the backend is running.`); });

    if (res.status === 401 && retry && session?.refresh_token) {
      const r = await fetch(`${API_URL}/auth/refresh`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ refresh_token: session.refresh_token }) });
      if (r.ok) {
        const data = await r.json();
        sessionStore.set({ ...data.session, user: data.user });
        return call(method, path, body, false);
      }
    }
    if (res.status === 401 && path !== '/auth/login') {
      sessionStore.clear();
      listeners.forEach((fn) => fn());
    }
    if (res.status === 204) return null;
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new ApiError(res.status, data.error || `Request failed (${res.status})`, data.errors);
    return data;
  }
  return {
    login: async (email, password) => {
      const data = await call('POST', '/auth/login', { email, password });
      sessionStore.set({ ...data.session, user: data.user });
      return data.user;
    },
    logout: async () => { await call('POST', '/auth/logout').catch(() => {}); sessionStore.clear(); },
    me: async () => (await call('GET', '/auth/me')).user,
    forgotPassword: (email) => call('POST', '/auth/forgot', { email }),
    resetPassword: (token, password) => call('POST', '/auth/reset', { access_token: token, password }),
    overview: () => call('GET', '/stats/overview'),
    analytics: (q) => call('GET', `/stats/analytics${qs(q)}`),
    incidents: (q) => call('GET', `/incidents${qs(q)}`),
    incident: (id) => call('GET', `/incidents/${id}`),
    evidence: (id) => call('GET', `/incidents/${id}/evidence`),
    setStatus: (id, body) => call('PATCH', `/incidents/${id}/status`, body),
    blocklist: (q) => call('GET', `/blocklist${qs(q)}`),
    responses: () => call('GET', '/responses'),
    watchlist: () => call('GET', '/watchlist'),
    block: (body) => call('POST', '/responses/block', body),
    unblock: (id) => call('POST', `/responses/unblock/${id}`),
    markSuspicious: (body) => call('POST', '/responses/mark-suspicious', body),
    report: (q) => call('GET', `/reports/summary${qs(q)}`),
    rules: () => call('GET', '/rules'),
    updateRule: (id, body) => call('PATCH', `/rules/${id}`, body),
    users: () => call('GET', '/users'),
    createUser: (body) => call('POST', '/users', body),
    resendInvite: (id) => call('POST', `/users/${id}/invite`),
    setRole: (id, role) => call('PATCH', `/users/${id}/role`, { role }),
    audit: (q) => call('GET', `/audit-logs${qs(q)}`),
    wazuhOverview: () => call('GET', '/wazuh/overview'),
    wazuhAlerts: (q) => call('GET', `/wazuh/alerts${qs(q)}`),
    simulate: null,
  };
}

export const api = DATA_MODE === 'api' ? createHttpBackend() : createDemoBackend({ sessionStore, ApiError });
