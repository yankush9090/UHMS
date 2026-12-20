import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { LayoutDashboard, ShieldAlert } from "lucide-react";
import { createMemoryRouter, RouterProvider } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { AppProviders } from "@/app/providers";
import { PageHeader } from "@/components/common";
import { DashboardLayout } from "@/layouts/dashboard/DashboardLayout";
import { useAuthContextStore } from "@/stores/authContextStore";
import { useUiStore } from "@/stores/uiStore";
import type { NavGroup } from "@/types/navigation";

describe("DashboardLayout and Responsive Navigation", () => {
  it("opens and closes the mobile navigation drawer and toggles desktop sidebar", async () => {
    const user = userEvent.setup();
    const router = createMemoryRouter(
      [
        {
          path: "/app",
          element: <DashboardLayout />,
          children: [
            {
              index: true,
              element: (
                <PageHeader
                  title="Test Module"
                  breadcrumbs={[{ label: "Home", path: "/" }, { label: "Test Module" }]}
                />
              ),
            },
          ],
        },
      ],
      { initialEntries: ["/app"] }
    );

    render(
      <AppProviders>
        <RouterProvider router={router} />
      </AppProviders>
    );

    expect(screen.getByRole("navigation", { name: "Breadcrumb" })).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Collapse sidebar/i }));
    expect(useUiStore.getState().sidebarCollapsed).toBe(true);

    await user.click(screen.getByRole("button", { name: /Open navigation menu/i }));
    expect(useUiStore.getState().mobileNavOpen).toBe(true);

    await user.click(screen.getByRole("button", { name: /Close navigation menu/i }));
    expect(useUiStore.getState().mobileNavOpen).toBe(false);
  });

  it("filters navigation items based on granted permissions", () => {
    const groups: NavGroup[] = [
      {
        id: "g1",
        title: "Core",
        items: [
          { id: "open", label: "Public Panel", path: "/app", icon: LayoutDashboard },
          {
            id: "restricted",
            label: "Admin Audit",
            path: "/app/audit",
            icon: ShieldAlert,
            requiredPermissions: ["audit:read"],
          },
        ],
      },
    ];

    useAuthContextStore.getState().setAuthorizationContext({ permissions: [] });

    const router = createMemoryRouter(
      [
        {
          path: "/app",
          element: <DashboardLayout navigationGroups={groups} />,
          children: [{ index: true, element: <div>Body</div> }],
        },
      ],
      { initialEntries: ["/app"] }
    );

    render(
      <AppProviders>
        <RouterProvider router={router} />
      </AppProviders>
    );

    expect(screen.getByText("Public Panel")).toBeInTheDocument();
    expect(screen.queryByText("Admin Audit")).not.toBeInTheDocument();
  });
});
