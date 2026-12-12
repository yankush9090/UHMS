import { ArrowRight, Layers, Shield, Server } from "lucide-react";
import { Link } from "react-router-dom";
import { Badge, buttonVariants, Card, CardContent, CardHeader, CardTitle } from "@/components/ui";
import { env } from "@/config/env";
import { APP_ROUTES } from "@/config/navigation";

export function LandingPage() {
  return (
    <div className="min-h-screen bg-surface-muted text-slate-900">
      <header className="border-b border-border bg-surface">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-4 sm:px-6">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-md bg-primary-600 text-sm font-bold text-white">
              U
            </div>
            <span className="text-base font-bold tracking-tight">{env.VITE_APP_NAME}</span>
            <Badge variant="primary">Foundation</Badge>
          </div>
          <div className="flex items-center gap-2">
            <Link
              to={APP_ROUTES.AUTH_LOGIN}
              className={buttonVariants({ variant: "outline", size: "sm" })}
            >
              Auth Route
            </Link>
            <Link
              to={APP_ROUTES.DASHBOARD}
              className={buttonVariants({ variant: "primary", size: "sm", className: "gap-2" })}
            >
              <span>Open Workspace</span>
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </Link>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-12 sm:px-6 lg:py-16">
        <div className="max-w-3xl space-y-4">
          <Badge variant="secondary">Enterprise Healthcare Architecture</Badge>
          <h1 className="text-3xl font-bold tracking-tight text-slate-900 sm:text-4xl">
            Universal Hospital Management System
          </h1>
          <p className="text-base text-slate-600 sm:text-lg">
            Modular frontend foundation built with React, TypeScript, Vite, Tailwind CSS,
            TanStack Query, Zustand, React Hook Form, and Zod — ready for UHMS microservice
            integration.
          </p>
          <div className="flex flex-wrap gap-3 pt-2">
            <Link
              to={APP_ROUTES.DASHBOARD}
              className={buttonVariants({ variant: "primary", size: "lg", className: "gap-2" })}
            >
              <span>Explore Application Shell</span>
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </Link>
            <Link
              to={APP_ROUTES.SYSTEM_STATUS}
              className={buttonVariants({ variant: "outline", size: "lg" })}
            >
              Check Backend Connectivity
            </Link>
          </div>
        </div>

        <div className="mt-12 grid gap-6 sm:grid-cols-2 lg:grid-cols-3">
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Layers className="h-4 w-4 text-primary-600" aria-hidden="true" />
                Design System
              </CardTitle>
            </CardHeader>
            <CardContent className="text-sm text-slate-600">
              Accessible UI primitives, responsive tables, dialogs, tabs, and feedback states
              tailored for clinical readability.
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Server className="h-4 w-4 text-secondary-600" aria-hidden="true" />
                API Foundation
              </CardTitle>
            </CardHeader>
            <CardContent className="text-sm text-slate-600">
              Axios client aligned with FastAPI <code className="font-mono">ApiResponse</code>{" "}
              envelopes, <code className="font-mono">X-Correlation-ID</code> headers, timeouts, and
              graceful error handling.
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Shield className="h-4 w-4 text-primary-600" aria-hidden="true" />
                Security-First
              </CardTitle>
            </CardHeader>
            <CardContent className="text-sm text-slate-600">
              Prepared route guards and in-memory token wiring without hardcoded secrets, fake
              authentication, or localStorage PHI.
            </CardContent>
          </Card>
        </div>
      </main>
    </div>
  );
}
