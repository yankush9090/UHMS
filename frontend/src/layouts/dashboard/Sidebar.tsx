import { useEffect } from "react";
import { ChevronLeft, ChevronRight, X } from "lucide-react";
import { NavLink } from "react-router-dom";
import { env } from "@/config/env";
import { hasAnyPermission, useAuthContextStore } from "@/stores/authContextStore";
import { useUiStore } from "@/stores/uiStore";
import type { NavGroup } from "@/types/navigation";
import { cn } from "@/utils/cn";

export interface SidebarProps {
  groups: NavGroup[];
}

export function Sidebar({ groups }: SidebarProps) {
  const collapsed = useUiStore((s) => s.sidebarCollapsed);
  const mobileOpen = useUiStore((s) => s.mobileNavOpen);
  const toggleCollapsed = useUiStore((s) => s.toggleSidebarCollapsed);
  const setMobileOpen = useUiStore((s) => s.setMobileNavOpen);
  const permissions = useAuthContextStore((s) => s.permissions);

  useEffect(() => {
    if (!mobileOpen) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setMobileOpen(false);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [mobileOpen, setMobileOpen]);

  const visibleGroups = groups
    .map((group) => ({
      ...group,
      items: group.items.filter((item) =>
        hasAnyPermission(permissions, item.requiredPermissions)
      ),
    }))
    .filter((group) => group.items.length > 0);

  const navContent = (isMobile: boolean) => (
    <div className="flex h-full flex-col justify-between bg-surface border-r border-border">
      <div>
        <div className="flex h-16 items-center justify-between border-b border-border px-4">
          <div className="flex items-center gap-2.5 overflow-hidden">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-primary-600 text-sm font-bold text-white">
              U
            </div>
            {(!collapsed || isMobile) && (
              <div className="truncate">
                <span className="block text-sm font-bold tracking-tight text-slate-900">
                  {env.VITE_APP_NAME}
                </span>
                <span className="block text-[11px] text-slate-500">Foundation Shell</span>
              </div>
            )}
          </div>
          {isMobile ? (
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              aria-label="Close navigation menu"
              className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-700"
            >
              <X className="h-5 w-5" aria-hidden="true" />
            </button>
          ) : (
            <button
              type="button"
              onClick={toggleCollapsed}
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              className="hidden rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-700 lg:inline-flex"
            >
              {collapsed ? (
                <ChevronRight className="h-4 w-4" aria-hidden="true" />
              ) : (
                <ChevronLeft className="h-4 w-4" aria-hidden="true" />
              )}
            </button>
          )}
        </div>

        <nav aria-label="Main navigation" className="space-y-6 p-3">
          {visibleGroups.map((group) => (
            <div key={group.id} className="space-y-1.5">
              {(!collapsed || isMobile) && (
                <p className="px-2.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  {group.title}
                </p>
              )}
              <ul className="space-y-1">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  return (
                    <li key={item.id}>
                      <NavLink
                        to={item.path}
                        end={item.path === "/app"}
                        onClick={() => isMobile && setMobileOpen(false)}
                        className={({ isActive }) =>
                          cn(
                            "flex items-center gap-3 rounded-md px-2.5 py-2 text-sm font-medium transition-colors",
                            isActive
                              ? "bg-primary-50 text-primary-700"
                              : "text-slate-600 hover:bg-slate-100 hover:text-slate-900",
                            collapsed && !isMobile && "justify-center px-2"
                          )
                        }
                        title={collapsed && !isMobile ? item.label : undefined}
                      >
                        <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                        {(!collapsed || isMobile) && (
                          <span className="truncate">{item.label}</span>
                        )}
                      </NavLink>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>
      </div>

      {(!collapsed || isMobile) && (
        <div className="border-t border-border p-3">
          <div className="rounded-md bg-surface-muted px-3 py-2 text-xs text-slate-500">
            Env: <span className="font-medium text-slate-700">{env.VITE_APP_ENV}</span>
          </div>
        </div>
      )}
    </div>
  );

  return (
    <>
      <aside
        className={cn(
          "hidden shrink-0 transition-all duration-200 lg:block",
          collapsed ? "w-16" : "w-64"
        )}
      >
        {navContent(false)}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-900/50"
            aria-hidden="true"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 w-64 max-w-[80vw]">{navContent(true)}</aside>
        </div>
      )}
    </>
  );
}
