import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { describe, expect, it } from "vitest";
import { configureApiClient } from "./api/client";
import { createQueryClient } from "./app";
import { Toaster } from "./components/toaster";
import { createAppRouter } from "./router";
import { DEFAULT_ORGANIZATION_ID, instanceStatus, problem } from "./test/fixtures";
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

describe("Instance setup routing gate", () => {
  it("leads every route to /setup until the Instance is initialized", async () => {
    server.use(
      http.get("/api/v1/instance/status", () =>
        HttpResponse.json(instanceStatus({ initialized: false, bootstrap_token_required: true })),
      ),
    );
    for (const path of ["/", "/login", "/orgs/unknown/projects", "/does-not-exist"]) {
      const { router, unmount } = renderAt(path);
      expect(
        await screen.findByRole("heading", { name: "Set up Scytale", level: 1 }),
      ).toBeInTheDocument();
      await waitFor(() => {
        expect(router.state.location.pathname).toBe("/setup");
      });
      expect(screen.queryByRole("heading", { name: "Sign in", level: 1 })).not.toBeInTheDocument();
      unmount();
    }
  });

  it("shows a loading state, never the setup form, while the Instance status is loading", async () => {
    const gate = Promise.withResolvers<void>();
    server.use(
      http.get("/api/v1/instance/status", async () => {
        await gate.promise;
        return HttpResponse.json(instanceStatus({ initialized: false }));
      }),
    );
    renderAt("/");
    expect(await screen.findByRole("status", { name: "Loading page" })).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Set up Scytale", level: 1 }),
    ).not.toBeInTheDocument();
    gate.resolve();
    expect(
      await screen.findByRole("heading", { name: "Set up Scytale", level: 1 }),
    ).toBeInTheDocument();
  });

  it("shows a retryable error instead of the setup form when Instance status cannot load", async () => {
    server.use(
      http.get("/api/v1/instance/status", () =>
        HttpResponse.json(problem({ request_id: "req-status-1" }), { status: 500 }),
      ),
    );
    const user = userEvent.setup();
    const { router } = renderAt("/");
    expect(
      await screen.findByRole("heading", { name: "Could not check the Instance status" }),
    ).toBeInTheDocument();
    expect(screen.getByText("req-status-1")).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Set up Scytale", level: 1 }),
    ).not.toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/");

    server.use(
      http.get("/api/v1/instance/status", () =>
        HttpResponse.json(instanceStatus({ initialized: false })),
      ),
    );
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(
      await screen.findByRole("heading", { name: "Set up Scytale", level: 1 }),
    ).toBeInTheDocument();
    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/setup");
    });
  });

  it("closes /setup after initialization and redirects a signed-in User home", async () => {
    const { router } = renderAt("/setup");
    await waitFor(() => {
      expect(router.state.location.pathname).toBe(`/orgs/${DEFAULT_ORGANIZATION_ID}/projects`);
    });
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Set up Scytale", level: 1 }),
    ).not.toBeInTheDocument();
  });

  it("closes /setup after initialization and sends a signed-out visitor to /login", async () => {
    signedOut();
    const { router } = renderAt("/setup");
    expect(await screen.findByRole("heading", { name: "Sign in", level: 1 })).toBeInTheDocument();
    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/login");
    });
  });
});
