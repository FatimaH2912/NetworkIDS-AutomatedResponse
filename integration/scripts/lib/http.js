'use strict';
/** Tiny fetch wrapper for the backend's machine-to-machine ingest routes (Node 18+ has fetch built in). */

function createClient({ apiUrl, ingestKey }) {
  const base = apiUrl.replace(/\/+$/, '');
  async function request(method, route, body, headers = {}) {
    const res = await fetch(base + route, {
      method,
      headers: { 'Content-Type': 'application/json', ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let data = null;
    try { data = await res.json(); } catch (e) { /* empty body */ }
    return { status: res.status, ok: res.ok, data };
  }
  return {
    base,
    /** POST to /ingest/<route> with the shared secret. */
    ingest: (route, body) => request('POST', '/ingest' + route, body, { 'X-Ingest-Key': ingestKey }),
    get: (route, token) => request('GET', route, undefined, token ? { Authorization: 'Bearer ' + token } : {}),
    post: (route, body, token) => request('POST', route, body, token ? { Authorization: 'Bearer ' + token } : {}),
  };
}

module.exports = { createClient };
