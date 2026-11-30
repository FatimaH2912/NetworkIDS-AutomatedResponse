// Vercel Function: the whole Express API (member4-backend/) behind /api/*.
// vercel.json rewrites every /api/... request here; Express sees the original path.
// The app is built once per function instance and reused across requests.
import { config, assertProductionConfig } from '../src/config/index.js';
import { createApp } from '../src/app.js';

let ready = null;
function getApp() {
  ready ??= (async () => {
    assertProductionConfig();
    return (await createApp(config)).app;
  })().catch((err) => {
    ready = null; // try again on the next request (e.g. after env vars are fixed)
    throw err;
  });
  return ready;
}

export default async function handler(req, res) {
  try {
    const app = await getApp();
    return app(req, res);
  } catch (err) {
    console.error('[api] failed to start:', err.message);
    res.statusCode = 503;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ error: 'The API is not configured yet. Check the server logs.' }));
  }
}
