import type { ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { APP_ROUTES } from "@/config/navigation";
import { hasAnyPermission, useAuthContextStore } from "@/stores/authContextStore";

export interface RouteGuardProps {
  children: ReactNode;
  requireAuth?: boolean;
  requiredPermissions?: string[];
  fallback?: ReactNode;
}

/**
 * Architectural route protection shell for future AUTH & RBAC/ABAC modules.
 * Enforces in-memory auth/permission checks on the client for UX only;
 * backend APIs enforce authoritative access control.
 */
export function RouteGuard({
  children,
  requireAuth = false,
  requiredPermissions,
  fallback,
}: RouteGuardProps) {
  const location = useLocation();
  const status = useAuthContextStore((s) => s.status);
  const permissions = useAuthContextStore((s) => s.permissions);

  if (requireAuth && status !== "authenticated") {
    return <Navigate to={APP_ROUTES.AUTH_LOGIN} state={{ from: location }} replace />;
  }

  if (requiredPermissions && !hasAnyPermission(permissions, requiredPermissions)) {
    return (
      fallback ?? (
        <div role="alert" className="rounded-lg border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900">
          You do not have permission to view this section.
        </div>
      )
    );
  }

  return <>{children}</>;
}
