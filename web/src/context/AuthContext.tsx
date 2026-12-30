import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { api, ApiError, type AdminUser } from "../api/client";

export type AuthStatus = "loading" | "authenticated" | "unauthenticated" | "error";

export interface AuthContextValue {
  status: AuthStatus;
  user: AdminUser | null;
  error: string | null;
  setUser: (user: AdminUser | null) => void;
  retry: () => Promise<void>;
  logout: () => Promise<void>;
}

export const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>("loading");
  const [user, setUserState] = useState<AdminUser | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadSession = useCallback(async () => {
    setStatus("loading");
    setError(null);
    try {
      const me = await api.getMe();
      setUserState(me);
      setStatus("authenticated");
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        setUserState(null);
        setStatus("unauthenticated");
      } else {
        setUserState(null);
        setError(
          err instanceof Error
            ? err.message
            : "Gagal memeriksa sesi admin di server."
        );
        setStatus("error");
      }
    }
  }, []);

  useEffect(() => {
    void loadSession();
  }, [loadSession]);

  const setUser = useCallback((next: AdminUser | null) => {
    setUserState(next);
    setError(null);
    setStatus(next ? "authenticated" : "unauthenticated");
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } finally {
      setUserState(null);
      setStatus("unauthenticated");
    }
  }, []);

  return (
    <AuthContext.Provider
      value={{ status, user, error, setUser, retry: loadSession, logout }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth harus digunakan di dalam AuthProvider.");
  }
  return ctx;
}
