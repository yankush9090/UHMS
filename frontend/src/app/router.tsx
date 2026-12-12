import { createBrowserRouter, type RouteObject } from "react-router-dom";
import { RouteGuard } from "@/app/RouteGuard";
import { APP_ROUTES } from "@/config/navigation";
import { AuthLayout } from "@/layouts/auth/AuthLayout";
import { DashboardLayout } from "@/layouts/dashboard/DashboardLayout";
import { AuthPlaceholderPage } from "@/pages/AuthPlaceholderPage";
import { DashboardOverviewPage } from "@/pages/DashboardOverviewPage";
import { DesignSystemPage } from "@/pages/DesignSystemPage";
import { LandingPage } from "@/pages/LandingPage";
import { NotFoundPage } from "@/pages/NotFoundPage";
import { PreferencesPage } from "@/pages/PreferencesPage";
import { SystemStatusPage } from "@/pages/SystemStatusPage";

export const appRoutes: RouteObject[] = [
  // Public routes
  {
    path: APP_ROUTES.HOME,
    element: <LandingPage />,
  },

  // Authentication routes (reserved for AUTH branch)
  {
    path: "/auth",
    element: <AuthLayout />,
    children: [
      {
        path: "login",
        element: <AuthPlaceholderPage />,
      },
    ],
  },

  // Application workspace routes
  {
    path: APP_ROUTES.DASHBOARD,
    element: (
      <RouteGuard requireAuth={false}>
        <DashboardLayout />
      </RouteGuard>
    ),
    children: [
      {
        index: true,
        element: <DashboardOverviewPage />,
      },
      {
        path: "system-status",
        element: <SystemStatusPage />,
      },
      {
        path: "design-system",
        element: <DesignSystemPage />,
      },
      {
        path: "preferences",
        element: <PreferencesPage />,
      },
    ],
  },

  // Not-found route
  {
    path: "*",
    element: <NotFoundPage />,
  },
];

export const router = createBrowserRouter(appRoutes);
