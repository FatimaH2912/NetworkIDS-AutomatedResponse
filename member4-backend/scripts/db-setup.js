// Sets up the Supabase database: runs every file in database/migrations/ that hasn't run yet,
// in order, then database/seed.sql. Safe to run again: applied migrations are recorded in
// public.schema_migrations and skipped.
//
// Usage: npm run db:setup        (needs DATABASE_URL in member4-backend/.env)
//
// DATABASE_URL is the Postgres connection string from Supabase: Project Settings -> Database ->
// Connection string -> "Session pooler" (works on every network), with your database password in it.
// It is a secret: keep it in .env, which is never committed.
import 'dotenv/config';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import pg from 'pg';

const dir = (p) => fileURLToPath(new URL(`../database/${p}`, import.meta.url));
const url = process.env.DATABASE_URL;
if (!url) {
  console.error('Set DATABASE_URL in member4-backend/.env first (Supabase: Project Settings -> Database -> Connection string -> Session pooler).');
  process.exit(1);
}

// Supabase requires TLS. Its certificate comes from Supabase's own authority, which Node doesn't
// know, so set DATABASE_CA_CERT to the CA file Supabase lets you download (Project Settings ->
// Database -> SSL) to have it checked. Without it the connection is still encrypted.
const ca = process.env.DATABASE_CA_CERT ? readFileSync(process.env.DATABASE_CA_CERT, 'utf8') : null;
// sslmode=disable in the URL is only for a local test database; Supabase always needs TLS.
const noTls = /[?&]sslmode=disable\b/.test(url);
const client = new pg.Client({ connectionString: url, ssl: noTls ? false : ca ? { ca, rejectUnauthorized: true } : { rejectUnauthorized: false } });

// Migrations that may already be in place from before this script existed (e.g. pasted into the
// SQL Editor): recognise them instead of running them twice.
const ALREADY_THERE = {
  '001_schema.sql': "select to_regclass('public.users') is not null as yes",
  '002_wazuh.sql': "select to_regclass('public.wazuh_agents') is not null as yes",
};

try {
  await client.connect();
  if (!ca && !noTls) console.log('(connection encrypted; set DATABASE_CA_CERT to also verify the server certificate)');
  await client.query('create table if not exists public.schema_migrations (name text primary key, applied_at timestamptz not null default now())');
  await client.query('alter table public.schema_migrations enable row level security');
  const done = new Set((await client.query('select name from public.schema_migrations')).rows.map((r) => r.name));

  for (const name of readdirSync(dir('migrations')).filter((f) => f.endsWith('.sql')).sort()) {
    if (done.has(name)) { console.log(`  ${name}: already applied`); continue; }
    if (ALREADY_THERE[name] && (await client.query(ALREADY_THERE[name])).rows[0].yes) {
      await client.query('insert into public.schema_migrations (name) values ($1)', [name]);
      console.log(`  ${name}: found in the database, recorded as applied`);
      continue;
    }
    await client.query('begin');
    try {
      await client.query(readFileSync(dir(`migrations/${name}`), 'utf8'));
      await client.query('insert into public.schema_migrations (name) values ($1)', [name]);
      await client.query('commit');
      console.log(`  ${name}: applied`);
    } catch (err) {
      await client.query('rollback');
      throw new Error(`${name} failed, nothing from it was kept: ${err.message}`);
    }
  }
  await client.query(readFileSync(dir('seed.sql'), 'utf8'));
  console.log('  seed.sql: detection rules in place');
  console.log('Database ready. Next: npm run admin:create -- --email you@example.com --name "Your Name"');
} catch (err) {
  console.error(`Database setup failed: ${err.message}`);
  process.exitCode = 1;
} finally {
  await client.end().catch(() => {});
}
