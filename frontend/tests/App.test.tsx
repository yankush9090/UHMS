import { render, screen } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { AppProviders } from "@/app/providers";
import { appRoutes } from "@/app/router";
import { RouteGuard } from "@/app/RouteGuard";

function renderAtRoute(initialPath: string) {
  const memoryRouter = createMemoryRouter(appRoutes, {
    initialEntries: [initialPath],
  });

  return render(
    <AppProviders>
      <RouterProvider router={memoryRouter} />
    </AppProviders>
  );
}

describe("Application Rendering and Routing", () => {
  it("renders the public landing page at '/'", () => {
    renderAtRoute("/");
    expect(
      screen.getByRole("heading", { name: /Universal Hospital Management System/i })
    ).toBeInTheDocument();
  });

  it("renders the authentication placeholder route at '/auth/login'", () => {
    renderAtRoute("/auth/login");
    expect(
      screen.getByRole("heading", { name: /Authentication Route Ready/i })
    ).toBeInTheDocument();
  });

  it("renders the dashboard workspace at '/app'", () => {
    renderAtRoute("/app");
    expect(
      screen.getByRole("heading", { name: /Workspace Overview/i })
    ).toBeInTheDocument();
  });

  it("renders the 404 page for unknown routes", () => {
    renderAtRoute("/unknown-hospital-route");
    expect(screen.getByRole("heading", { name: /Page Not Found/i })).toBeInTheDocument();
  });

  it("redirects unauthenticated users when RouteGuard requireAuth is true", () => {
    const guardedRouter = createMemoryRouter(
      [
        {
          path: "/protected",
          element: (
            <RouteGuard requireAuth>
              <div>Protected Content</div>
            </RouteGuard>
          ),
        },
        {
          path: "/auth/login",
          element: <div>Auth Login Destination</div>,
        },
      ],
      { initialEntries: ["/protected"] }
    );

    render(
      <AppProviders>
        <RouterProvider router={guardedRouter} />
      </AppProviders>
    );

    expect(screen.getByText("Auth Login Destination")).toBeInTheDocument();
    expect(screen.queryByText("Protected Content")).not.toBeInTheDocument();
  });
});
