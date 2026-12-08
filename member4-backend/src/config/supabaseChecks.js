// Read-only checks on a Supabase project's setup, used at startup and by `npm run supabase:check`.

// Whether anyone can create an account through Supabase's public sign-up API. The backend gives
// such accounts no access (migration 003), but they should be switched off anyway.
// Returns true / false, or null when it can't tell.
export async function signupsEnabled({ url, anonKey }) {
  try {
    const res = await fetch(`${url.replace(/\/+$/, '')}/auth/v1/settings`, { headers: { apikey: anonKey } });
    if (!res.ok) return null;
    const s = await res.json();
    return typeof s.disable_signup === 'boolean' ? !s.disable_signup : null;
  } catch {
    return null;
  }
}

export const SIGNUP_WARNING = 'Supabase sign-ups are ON: anyone with the public key can create an account (it gets no access, '
  + 'but turn it off): Supabase -> Authentication -> Sign In / Providers -> "Allow new users to sign up".';
