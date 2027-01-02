import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen, waitFor } from "@testing-library/react";
import { HttpResponse, http } from "msw";
import { describe, expect, it } from "vitest";
import { configureApiClient } from "./api/client";
import { createQueryClient } from "./app";
import { Toaster } from "./components/toaster";
import { createAppRouter } from "./router";
import { problem } from "./test/fixtures";
import { server } from "./test/server";

configureApiClient();

function signedOut() {
  server.use(
    http.get("/api/v1/users/me", () =>
      HttpResponse.json(
        problem({
          status: 401,
          code: "unauthenticated",
          title: "Unauthorized",
          detail: "Authentication is required.",
        }),
        { status: 401 },
      ),
    ),
  );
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

  it("shows the Instance status on / for a signed-in User", async () => {
    renderAt("/");
    expect(await screen.findByRole("heading", { name: "Scytale", level: 1 })).toBeInTheDocument();
    expect(await screen.findByText("This Instance is not set up yet.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Sign out" })).toBeInTheDocument();
  });

  it("shows the shared not-found message for unknown URLs when signed in", async () => {
    renderAt("/orgs/unknown/projects");
    expect(
      await screen.findByRole("heading", { name: "Not found, or you don't have access" }),
    ).toBeInTheDocument();
  });
});
