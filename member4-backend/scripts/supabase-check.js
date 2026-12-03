// Checks that real sign-in is set up: Supabase keys, database tables, an administrator, and
// sign-ups switched off. Reads only; changes nothing.  Usage: npm run supabase:check
import { createClient } from '@supabase/supabase-js';
import { config } from '../src/config/index.js';
import { signupsEnabled } from '../src/config/supabaseChecks.js';

const { url, anonKey, serviceRoleKey } = config.supabase;
const results = [];
const ok = (m) => results.push(`  ok    ${m}`);
const bad = (m) => { results.push(`  FIX   ${m}`); process.exitCode = 1; };
const warn = (m) => results.push(`  note  ${m}`);

if (!url || !anonKey || !serviceRoleKey) {
  bad('SUPABASE_URL, SUPABASE_ANON_KEY and SUPABASE_SERVICE_ROLE_KEY must all be in member4-backend/.env');
} else {
  ok('Supabase keys are set');
  const db = createClient(url, serviceRoleKey, { auth: { persistSession: false, autoRefreshToken: false } });
  const table = async (t) => !(await db.from(t).select('id', { head: true, count: 'exact' })).error;
  if (await table('incidents')) ok('database tables exist'); else bad('database tables missing: run npm run db:setup');
  if (await table('wazuh_agents')) ok('Wazuh tables exist (002)'); else bad('Wazuh tables missing: run npm run db:setup');
  const { count } = await db.from('users').select('id', { head: true, count: 'exact' }).eq('role', 'ADMIN');
  if (count > 0) ok(`${count} administrator(s)`); else bad('no administrator yet: npm run admin:create -- --email you@example.com --name "Your Name"');
  const signups = await signupsEnabled({ url, anonKey });
  if (signups === false) ok('public sign-ups are off');
  else if (signups === true) bad('public sign-ups are ON: Supabase -> Authentication -> Sign In / Providers -> turn off "Allow new users to sign up"');
  else warn('could not read the sign-up setting; check it is off in Supabase -> Authentication');
}
if (config.mode !== 'supabase') warn(`DATA_MODE is "${config.mode}": set DATA_MODE=supabase (or remove it) to use real accounts`);
warn(`invite and reset links go to ${config.appUrl}/reset-password: add it in Supabase -> Authentication -> URL Configuration -> Redirect URLs`);
console.log(`Real sign-in check:\n${results.join('\n')}`);
