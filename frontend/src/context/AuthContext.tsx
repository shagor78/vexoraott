import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { apiFetch, clearSessionToken } from '../services/api.ts';
import { UserDevice, UserProfile, UserSubscription, WalletInfo } from '../types/platform.ts';

interface AuthContextValue {
  user: UserProfile | null;
  wallet: WalletInfo | null;
  activeSubscription: UserSubscription | null;
  devices: UserDevice[];
  loading: boolean;
  isAdmin: boolean;
  refreshSession: () => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [wallet, setWallet] = useState<WalletInfo | null>(null);
  const [activeSubscription, setActiveSubscription] = useState<UserSubscription | null>(null);
  const [devices, setDevices] = useState<UserDevice[]>([]);
  const [loading, setLoading] = useState(true);

  const refreshSession = useCallback(async () => {
    try {
      const data = await apiFetch('/api/auth/me');
      setUser(data.user);
      setWallet(data.wallet);
      setActiveSubscription(data.activeSubscription);
      setDevices(data.devices || []);
    } catch {
      setUser(null);
      setWallet(null);
      setActiveSubscription(null);
      setDevices([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    (async () => {
      if (active) {
        await refreshSession();
      }
    })();

    return () => {
      active = false;
    };
  }, [refreshSession]);

  const logout = useCallback(async () => {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      // ignore
    }
    clearSessionToken();
    setUser(null);
    setWallet(null);
    setActiveSubscription(null);
    setDevices([]);
  }, []);

  const isAdmin = Boolean(
    user && ['admin', 'super_admin', 'editor', 'operator'].includes(user.role)
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        wallet,
        activeSubscription,
        devices,
        loading,
        isAdmin,
        refreshSession,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
