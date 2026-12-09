import { config, assertProductionConfig } from './config/index.js';
import { createApp } from './app.js';
import { signupsEnabled, SIGNUP_WARNING } from './config/supabaseChecks.js';

assertProductionConfig();
const { app } = await createApp(config);

app.listen(config.port, () => {
  console.log(`Hybrid IDS API listening on http://localhost:${config.port}/api`);
  console.log(`  data mode:     ${config.mode}${config.mode === 'mock' ? ' (in-memory seeded data, resets on restart)' : ''}`);
  console.log(`  auto-block at risk ${config.response.autoBlockThreshold}+; test networks: ${config.response.allowedResponseCidrs.join(', ')}`);
  if (config.mode === 'mock') console.log('  demo logins:   admin@ids.lab / analyst@ids.lab / viewer@ids.lab  (password in README)');
  if (config.mode === 'supabase') signupsEnabled(config.supabase).then((on) => { if (on) console.warn(`  WARNING: ${SIGNUP_WARNING}`); });
});
