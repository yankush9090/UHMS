import { Link, Outlet } from "react-router-dom";
import { ShieldCheck } from "lucide-react";
import { env } from "@/config/env";
import { APP_ROUTES } from "@/config/navigation";

export function AuthLayout() {
  return (
    <div className="flex min-h-screen flex-col justify-between bg-surface-muted px-4 py-8 sm:px-6 lg:px-8">
      <div className="mx-auto flex w-full max-w-md flex-col items-center">
        <Link
          to={APP_ROUTES.HOME}
          className="mb-6 flex items-center gap-2.5 text-slate-900 hover:opacity-90"
        >
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary-600 text-white shadow-xs">
            <ShieldCheck className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <span className="block text-base font-bold tracking-tight">{env.VITE_APP_NAME}</span>
            <span className="block text-xs text-slate-500">
              Universal Hospital Management System
            </span>
          </div>
        </Link>

        <main className="w-full rounded-xl border border-border bg-surface p-6 shadow-card sm:p-8">
          <Outlet />
        </main>
      </div>

      <footer className="mt-8 text-center text-xs text-slate-500">
        {env.VITE_APP_NAME} Platform Foundation · Authentication integrated via AUTH module
      </footer>
    </div>
  );
}
