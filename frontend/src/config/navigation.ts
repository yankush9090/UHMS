import { Activity, Layers, LayoutDashboard, Settings2 } from "lucide-react";
import type { NavGroup } from "@/types/navigation";

export const APP_ROUTES = {
  HOME: "/",
  DASHBOARD: "/app",
  SYSTEM_STATUS: "/app/system-status",
  DESIGN_SYSTEM: "/app/design-system",
  SETTINGS_FOUNDATION: "/app/preferences",
  AUTH_LOGIN: "/auth/login",
} as const;

export const defaultNavigationGroups: NavGroup[] = [
  {
    id: "platform",
    title: "Platform Foundation",
    items: [
      {
        id: "overview",
        label: "Workspace Overview",
        path: APP_ROUTES.DASHBOARD,
        icon: LayoutDashboard,
      },
      {
        id: "system-status",
        label: "System Connectivity",
        path: APP_ROUTES.SYSTEM_STATUS,
        icon: Activity,
      },
      {
        id: "design-system",
        label: "Design System",
        path: APP_ROUTES.DESIGN_SYSTEM,
        icon: Layers,
      },
      {
        id: "preferences",
        label: "Client Preferences",
        path: APP_ROUTES.SETTINGS_FOUNDATION,
        icon: Settings2,
      },
    ],
  },
];
