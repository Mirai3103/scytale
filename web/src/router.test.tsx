import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen, waitFor } from "@testing-library/react";
import { http } from "msw";
import { describe, expect, it } from "vitest";
import { configureApiClient } from "./api/client";
import { createQueryClient } from "./app";
import { Toaster } from "./components/toaster";
import { createAppRouter } from "./router";
import { DEFAULT_ORGANIZATION_ID } from "./test/fixtures";
import { server, signedOutResponse } from "./test/server";

configureApiClient();

function signedOut() {
  server.use(http.get("/api/v1/users/me", () => signedOutResponse()));
}

function renderAt(path: string) {
  const history = createMemoryHistory({ initialEntries: [path] });
  const router = createAppRouter(history);
  const view = render(
    <QueryClientProvider client={createQueryClient()}>
      <RouterProvider router={router} />
      <Toaster />
    </QueryClientProvider>,
  );
  return { router, ...view };
}

describe("app routing", () => {
  it("sends signed-out visitors to /login with the requested page as the return address", async () => {
    signedOut();
    const { router } = renderAt("/");
    expect(await screen.findByRole("heading", { name: "Sign in", level: 1 })).toBeInTheDocument();
    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/login");
      expect(router.state.location.search).toEqual({ redirect: "/" });
    });
  });

  it("sends signed-out visitors on a deep link to /login and remembers the path", async () => {
    signedOut();
    const { router } = renderAt("/orgs/unknown/projects");
    expect(await screen.findByRole("heading", { name: "Sign in", level: 1 })).toBeInTheDocument();
    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/login");
      expect(router.state.location.search).toEqual({ redirect: "/orgs/unknown/projects" });
    });
  });

  it("opens the Organization's Projects page on / for a signed-in User", async () => {
    const { router } = renderAt("/");
    await waitFor(() => {
      expect(router.state.location.pathname).toBe(`/orgs/${DEFAULT_ORGANIZATION_ID}/projects`);
    });
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /User menu/i })).toBeInTheDocument();
  });

  it("shows the shared not-found message for unknown URLs when signed in", async () => {
    renderAt("/orgs/unknown/projects");
    expect(
      await screen.findByRole("heading", { name: "Not found, or you don't have access" }),
    ).toBeInTheDocument();
  });

  it("redirects a signed-in User away from /login to the requested safe path", async () => {
    const { router } = renderAt("/login?redirect=%2Forgs%2Fabc%2Fprojects");
    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/orgs/abc/projects");
    });
    expect(
      await screen.findByRole("heading", { name: "Not found, or you don't have access" }),
    ).toBeInTheDocument();
  });

  it("redirects a signed-in User from /login with return-path query and hash intact", async () => {
    const target = "/orgs/abc/projects?tab=members#list";
    const { router } = renderAt(`/login?redirect=${encodeURIComponent(target)}`);
    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/orgs/abc/projects");
    });
    expect(router.state.location.search).toEqual({ tab: "members" });
    expect(router.state.location.hash).toBe("list");
    expect(
      await screen.findByRole("heading", { name: "Not found, or you don't have access" }),
    ).toBeInTheDocument();
  });

  it("redirects a signed-in User on /login to / when the return path is missing or external", async () => {
    const missing = renderAt("/login");
    await waitFor(() => {
      expect(missing.router.state.location.pathname).toBe(
        `/orgs/${DEFAULT_ORGANIZATION_ID}/projects`,
      );
    });
    missing.unmount();

    const external = renderAt("/login?redirect=https%3A%2F%2Fevil.example%2Fsteal");
    await waitFor(() => {
      expect(external.router.state.location.pathname).toBe(
        `/orgs/${DEFAULT_ORGANIZATION_ID}/projects`,
      );
    });
  });
});
