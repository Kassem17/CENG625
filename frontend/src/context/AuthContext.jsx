import { createContext, useContext, useEffect, useState } from 'react';
import api from '../services/api';
import { setTrustScope } from '../crypto/trustStore';
const AuthContext = createContext(null);
export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  useEffect(() => {
    if (!sessionStorage.getItem('ss_token')) { setLoading(false); return; }
    api.get('/auth/me').then(r => { setTrustScope(r.data.user.id); setUser(r.data.user); }).catch(() => sessionStorage.removeItem('ss_token')).finally(() => setLoading(false));
  }, []);
  const accept = data => { sessionStorage.setItem('ss_token', data.token); setTrustScope(data.user.id); setUser(data.user); };
  const logout = () => { sessionStorage.removeItem('ss_token'); setTrustScope(null); setUser(null); };
  return <AuthContext.Provider value={{ user, loading, accept, logout }}>{children}</AuthContext.Provider>;
}
export const useAuth = () => useContext(AuthContext);
