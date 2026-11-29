-- Baseline configuration data. Run after migrations/001_schema.sql and migrations/002_wazuh.sql.
-- (Demo incidents can be loaded with: cd member4-backend && npm run seed:supabase)

insert into public.detection_rules (key, name, attack_type, description, enabled, threshold, window_seconds, params, updated_by) values
  ('NET_PORT_SCAN',     'Port scan',                       'PORT_SCAN',   'One source contacts more than N distinct destination ports on a host within the window.', true, 15,   10,  '{"min_syn_ratio": 0.7}', 'setup'),
  ('NET_BRUTE_FORCE',   'Brute force',                     'BRUTE_FORCE', 'Repeated connection attempts from one source to an authentication service (22, 3389, 21) within the window.', true, 10, 60, '{"services": [21, 22, 3389]}', 'setup'),
  ('NET_HIGH_VOLUME',   'High volume / DoS',               'DOS',         'Packet rate from one source exceeds N packets/second, sustained for the window.', true, 2000, 5, '{"metric": "packets_per_sec"}', 'setup'),
  ('NET_REPEATED_CONN', 'Suspicious repeated connections', 'SUSPICIOUS',  'More than N short-lived or failed connections to the same destination within the window.', true, 40, 120, '{"max_flow_duration_sec": 1}', 'setup')
on conflict (key) do nothing;

-- First administrator: create the user in Supabase Dashboard -> Authentication -> Users,
-- then promote them (replace the email):
-- update public.users set role = 'ADMIN' where email = 'you@example.com';
