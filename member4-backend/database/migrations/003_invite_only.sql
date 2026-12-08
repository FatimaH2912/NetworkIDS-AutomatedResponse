-- Invite-only access. Run after 002_wazuh.sql.
--
-- 001 gave every new Supabase Auth user a VIEWER profile automatically. With real people that is
-- a hole: anyone who knows the project's public (anon) key can sign up through Supabase's API and
-- would then see the dashboard. From now on the backend writes the profile itself when an
-- administrator adds someone (Users and roles page, or `npm run admin:create` for the first
-- administrator). An auth user without a profile row gets no access: the backend refuses the
-- sign-in and row-level security sees no role.
--
-- Also turn off sign-ups in Supabase (Authentication -> Sign In / Providers -> "Allow new users to
-- sign up"). Invites still work with sign-ups off; `npm run supabase:check` warns if they are on.

drop trigger if exists on_auth_user_created on auth.users;
drop function if exists public.handle_new_auth_user();
