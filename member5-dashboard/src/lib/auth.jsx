import { createContext, useContext, useEffect, useState, useCallback } from 'react';
import { api, sessionStore, onSessionExpired } from '../services/client.js';
import { can as canRole } from '@shared/rbac.js';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => sessionStore.get()?.user ?? null);
  const [expired, setExpired] = useState(false);

  useEffect(() => onSessionExpired(() => { setUser(null); setExpired(true); }), []);

  // Refresh the role from the server on load, so a role change by an admin applies.
  useEffect(() => {
    if (!user) return;
    api.me().then((u) => {
      setUser(u);
      const s = sessionStore.get();
      if (s) sessionStore.set({ ...s, user: u });
    }).catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const login = useCallback(async (email, password) => {
    const u = await api.login(email, password);
    setExpired(false);
    setUser(u);
    return u;
  }, []);
  const logout = useCallback(async () => { await api.logout(); setUser(null); }, []);
  const can = useCallback((perm) => Boolean(user && canRole(user.role, perm)), [user]);

  return <AuthContext.Provider value={{ user, login, logout, can, expired }}>{children}</AuthContext.Provider>;
}

export const useAuth = () => useContext(AuthContext);
