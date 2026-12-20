import { create } from "zustand";
import type { AuthStatus } from "@/types/navigation";

/**
 * In-memory authentication context shell for future AUTH module integration.
 * Tokens are intentionally kept in memory only (never localStorage) and no
 * dummy authentication or hardcoded credentials are provided here.
 */
interface AuthContextState {
  status: AuthStatus;
  accessToken: string | null;
  permissions: string[];
  roles: string[];
  setAccessToken: (token: string | null) => void;
  setAuthorizationContext: (context: {
    roles?: string[];
    permissions?: string[];
  }) => void;
  clearAuthContext: () => void;
}

export const useAuthContextStore = create<AuthContextState>((set) => ({
  status: "unauthenticated",
  accessToken: null,
  permissions: [],
  roles: [],
  setAccessToken: (token) =>
    set({
      accessToken: token,
      status: token ? "authenticated" : "unauthenticated",
    }),
  setAuthorizationContext: ({ roles = [], permissions = [] }) =>
    set({ roles, permissions }),
  clearAuthContext: () =>
    set({
      status: "unauthenticated",
      accessToken: null,
      permissions: [],
      roles: [],
    }),
}));

export function hasAnyPermission(
  granted: string[],
  required?: string[]
): boolean {
  if (!required || required.length === 0) {
    return true;
  }
  return required.some((perm) => granted.includes(perm));
}
