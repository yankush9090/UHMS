import { Outlet } from "react-router-dom";
import { ErrorBoundary } from "@/components/feedback/ErrorBoundary";
import { defaultNavigationGroups } from "@/config/navigation";
import { Header } from "@/layouts/dashboard/Header";
import { Sidebar } from "@/layouts/dashboard/Sidebar";
import type { NavGroup } from "@/types/navigation";

export interface DashboardLayoutProps {
  navigationGroups?: NavGroup[];
}

export function DashboardLayout({
  navigationGroups = defaultNavigationGroups,
}: DashboardLayoutProps) {
  return (
    <div className="flex min-h-screen bg-surface-muted text-slate-900">
      <Sidebar groups={navigationGroups} />
      <div className="flex min-w-0 flex-1 flex-col">
        <Header />
        <main className="flex-1 p-4 sm:p-6 lg:p-8">
          <div className="mx-auto max-w-7xl">
            <ErrorBoundary>
              <Outlet />
            </ErrorBoundary>
          </div>
        </main>
      </div>
    </div>
  );
}
