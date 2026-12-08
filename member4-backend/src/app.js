import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import { buildRouter } from './routes/index.js';
import { createServices } from './services/services.js';
import { createMemoryStore } from '../mock-data/memoryStore.js';
import { buildSeed } from '../mock-data/seed.js';
import { createMockAuth } from './services/auth/mockAuth.js';

// Builds the app. Pass { store, authProvider } to override (tests, Supabase).
export async function createApp(config, overrides = {}) {
  let { store, authProvider } = overrides;
  if (!store || !authProvider) {
    if (config.mode === 'supabase') {
      const { createSupabaseStore } = await import('./config/supabaseStore.js');
      const { createSupabaseAuth } = await import('./services/auth/supabaseAuth.js');
      store = store || createSupabaseStore(config.supabase);
      authProvider = authProvider || createSupabaseAuth({ ...config.supabase, store, appUrl: config.appUrl, inviteByEmail: config.inviteByEmail });
    } else {
      store = store || createMemoryStore(buildSeed(new Date()));
      authProvider = authProvider || await createMockAuth({ store, secret: config.jwtSecret, appUrl: config.appUrl });
    }
  }
  const services = createServices({ store, config: config.response, auth: authProvider });

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use(helmet());
  app.use(cors({
    origin(origin, cb) {
      if (!origin || config.corsOrigins.includes(origin)) return cb(null, true);
      cb(null, false);
    },
    methods: ['GET', 'POST', 'PATCH', 'DELETE'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Ingest-Key'],
    maxAge: 600,
  }));
  app.use(express.json({ limit: '1mb' }));

  app.use('/api', buildRouter({ services, authProvider, config, store }));
  app.use('/api', (req, res) => res.status(404).json({ error: 'Not found.' }));

  // Error handler: validation and HTTP errors pass through; everything else is a generic 500.
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Malformed JSON body.' });
    if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Request body too large.' });
    const status = Number.isInteger(err.status) && err.status >= 400 && err.status < 600 ? err.status : 500;
    if (status >= 500) console.error(err);
    const body = { error: status >= 500 ? 'Internal server error.' : err.message };
    if (err.errors) body.errors = err.errors;
    if (err.details && status < 500) body.details = err.details;
    res.status(status).json(body);
  });

  return { app, services, store, authProvider };
}
