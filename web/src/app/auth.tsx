/**
 * 登录态。令牌与当前用户存在 localStorage，接口层统一带 Token 头；
 * 任何接口返回业务码 401 时由 {@link onUnauthorized} 清空登录态并回到登录页。
 */
import * as React from "react";
import { http, onUnauthorized, session } from "../lib/api";

export type Role = "admin" | "operator" | "auditor";

export const ROLE_LABEL: Record<string, string> = {
  admin: "管理员",
  operator: "操作员",
  auditor: "审计员",
};

export interface AuthUser {
  username: string;
  role?: string;
}

interface LoginResult {
  username: string;
  token: string;
  role?: string;
}

interface AuthValue {
  user: AuthUser | null;
  signIn: (username: string, password: string) => Promise<void>;
  signOut: () => Promise<void>;
  isAdmin: boolean;
  /** 能发起写操作：管理员与操作员 */
  canWrite: boolean;
}

const AuthContext = React.createContext<AuthValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = React.useState<AuthUser | null>(() => session.user());

  React.useEffect(() => {
    onUnauthorized(() => {
      session.clear();
      setUser(null);
    });
    return () => onUnauthorized(null);
  }, []);

  const value = React.useMemo<AuthValue>(() => {
    const role = user?.role ?? "";
    return {
      user,
      async signIn(username, password) {
        const result = await http.post<LoginResult>("/api/user/login", { username, password });
        session.save(result.token, { username: result.username || username, role: result.role });
        setUser({ username: result.username || username, role: result.role });
      },
      async signOut() {
        try {
          await http.get("/api/user/logout");
        } catch {
          /* 令牌已失效时登出接口也会报错，本地照常清理 */
        }
        session.clear();
        setUser(null);
      },
      isAdmin: role === "admin",
      canWrite: role !== "auditor",
    };
  }, [user]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = React.useContext(AuthContext);
  if (!context) throw new Error("useAuth 必须在 AuthProvider 内使用");
  return context;
}
