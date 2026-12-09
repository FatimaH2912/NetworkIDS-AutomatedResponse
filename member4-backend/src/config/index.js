import 'dotenv/config';

const list = (v, d) => (v ? v.split(',').map((s) => s.trim()).filter(Boolean) : d);
// Vercel provides this deployment's production domain. In the group repo the dashboard
// (member5-dashboard) is deployed separately, so its address must be listed in CORS_ORIGINS.
const vercelUrl = process.env.VERCEL_PROJECT_PRODUCTION_URL ? `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}` : null;
const bool = (v, d) => (v == null || v === '' ? d : ['1', 'true', 'yes'].includes(String(v).toLowerCase()));

// Supabase settings. Vercel's Supabase integration creates these automatically; the
// alternatives cover its NEXT_PUBLIC_* copies and Supabase's newer publishable/secret keys.
const env = (...names) => names.map((n) => process.env[n]).find(Boolean);
const supabase = {
  url: env('SUPABASE_URL', 'NEXT_PUBLIC_SUPABASE_URL'),
  anonKey: env('SUPABASE_ANON_KEY', 'SUPABASE_PUBLISHABLE_KEY', 'NEXT_PUBLIC_SUPABASE_ANON_KEY', 'NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY'),
  serviceRoleKey: env('SUPABASE_SERVICE_ROLE_KEY', 'SUPABASE_SECRET_KEY'),
};
const hasSupabase = Boolean(supabase.url && supabase.anonKey && supabase.serviceRoleKey);
const mode = process.env.DATA_MODE || (hasSupabase ? 'supabase' : 'mock');

export const config = {
  port: Number(process.env.PORT) || 4000,
  env: process.env.NODE_ENV || 'development',
  mode, // 'mock' (in-memory seeded data) | 'supabase'
  corsOrigins: list(process.env.CORS_ORIGINS, ['http://localhost:5173', vercelUrl].filter(Boolean)),
  // Where the dashboard lives; password-reset emails link to <appUrl>/reset-password.
  // Defaults to the first CORS origin (the dashboard), not this API's own address.
  appUrl: (process.env.APP_URL || list(process.env.CORS_ORIGINS, [])[0] || 'http://localhost:5173').replace(/\/+$/, ''),

  // Mock-mode JWT secret. In supabase mode, Supabase issues and verifies tokens.
  jwtSecret: process.env.JWT_SECRET || 'dev-only-change-me',
  // Supabase mode: true makes Supabase email each invite. Off by default, because Supabase's
  // built-in email only reaches members of your Supabase team; the dashboard shows the link instead.
  inviteByEmail: bool(process.env.INVITE_BY_EMAIL, false),
  // Shared secret for the detection pipeline (Members 1-3) and Member 2's Wazuh services.
  ingestApiKey: process.env.INGEST_API_KEY || (mode === 'mock' ? 'dev-ingest-key' : ''),

  supabase,

  response: {
    allowedResponseCidrs: list(process.env.ALLOWED_RESPONSE_CIDRS, ['192.168.56.0/24']),
    autoBlockEnabled: bool(process.env.AUTO_BLOCK_ENABLED, true),
    autoBlockThreshold: Number(process.env.AUTO_BLOCK_THRESHOLD) || 81,
    autoMarkThreshold: Number(process.env.AUTO_MARK_THRESHOLD) || 61,
    defaultBlockMinutes: Number(process.env.DEFAULT_BLOCK_MINUTES) || 60,
  },
};

export function assertProductionConfig() {
  if (config.env !== 'production') return;
  const problems = [];
  if (config.mode === 'mock' && !bool(process.env.ALLOW_MOCK_IN_PRODUCTION, false)) problems.push('DATA_MODE=mock in production (set ALLOW_MOCK_IN_PRODUCTION=true for a demo deployment)');
  if (config.jwtSecret === 'dev-only-change-me' && config.mode === 'mock') problems.push('JWT_SECRET is the development default');
  if (!config.ingestApiKey || config.ingestApiKey === 'dev-ingest-key') problems.push('INGEST_API_KEY must be set to a strong random value');
  if (config.mode === 'supabase' && !hasSupabase) problems.push('DATA_MODE=supabase but the Supabase URL and keys are missing (connect the Supabase database to the Vercel project)');
  if (problems.length) throw new Error(`Refusing to start:\n - ${problems.join('\n - ')}`);
}
