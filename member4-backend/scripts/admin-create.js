// Creates the first administrator (or makes an existing account an administrator) in Supabase,
// and prints a one-time link where they choose their own password. Everyone else is then added
// from the dashboard's Users and roles page.
//
// Usage: npm run admin:create -- --email you@example.com --name "Your Name"
// Needs SUPABASE_URL, SUPABASE_ANON_KEY and SUPABASE_SERVICE_ROLE_KEY in member4-backend/.env,
// and the database set up first (npm run db:setup).
import { createClient } from '@supabase/supabase-js';
import { config } from '../src/config/index.js';

const arg = (name) => { const i = process.argv.indexOf(`--${name}`); return i > -1 ? process.argv[i + 1] : undefined; };
const email = String(arg('email') || '').toLowerCase().trim();
const name = String(arg('name') || '').trim() || email.split('@')[0];
const { url, serviceRoleKey } = config.supabase;

if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
  console.error('Usage: npm run admin:create -- --email you@example.com --name "Your Name"');
  process.exit(1);
}
if (!url || !serviceRoleKey) {
  console.error('Set SUPABASE_URL, SUPABASE_ANON_KEY and SUPABASE_SERVICE_ROLE_KEY in member4-backend/.env first.');
  process.exit(1);
}

const admin = createClient(url, serviceRoleKey, { auth: { persistSession: false, autoRefreshToken: false } });
const redirectTo = `${config.appUrl}/reset-password`;

async function findAuthUser() {
  for (let page = 1; page < 50; page++) {
    const { data, error } = await admin.auth.admin.listUsers({ page, perPage: 200 });
    if (error) throw error;
    const hit = data.users.find((u) => u.email?.toLowerCase() === email);
    if (hit || data.users.length < 200) return hit || null;
  }
  return null;
}

try {
  let authUser = await findAuthUser();
  let link;
  if (!authUser) {
    const { data, error } = await admin.auth.admin.generateLink({ type: 'invite', email, options: { data: { name }, redirectTo } });
    if (error) throw error;
    authUser = data.user; link = data.properties?.action_link;
  } else {
    const { data, error } = await admin.auth.admin.generateLink({ type: 'recovery', email, options: { redirectTo } });
    if (error) throw error;
    link = data.properties?.action_link;
  }
  const { error: upErr } = await admin.from('users').upsert({ id: authUser.id, name, email, role: 'ADMIN' }, { onConflict: 'id' });
  if (upErr) throw new Error(`${upErr.message} (has npm run db:setup been run?)`);
  console.log(`${name} <${email}> is an Administrator.`);
  console.log(`\nOpen this link to choose the password (it works once):\n${link}\n`);
  console.log(`It lands on ${redirectTo}: the dashboard must be running there, and that address must be in`);
  console.log('Supabase -> Authentication -> URL Configuration -> Redirect URLs.');
} catch (err) {
  console.error(`Could not create the administrator: ${err.message}`);
  process.exitCode = 1;
}
