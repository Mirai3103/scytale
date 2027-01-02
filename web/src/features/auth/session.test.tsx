import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { configureApiClient } from "@/api/client";
import { getReadyzOptions } from "@/api/generated/@tanstack/react-query.gen";
import { createQueryClient } from "@/app";
import { Toaster } from "@/components/toaster";
import { resetSessionSync } from "@/lib/session-sync";
import { createAppRouter } from "@/router";
import { storedValueCount } from "@/test/browser-storage";
import { DEFAULT_ORGANIZATION_ID, problem } from "@/test/fixtures";
import { server, signedOutResponse } from "@/test/server";

configureApiClient();

type MessageListener = (event: MessageEvent) => void;

class FakeBroadcastChannel {
  static readonly all = new Map<string, Set<FakeBroadcastChannel>>();
  onmessage: MessageListener | null = null;
  readonly listeners = new Set<MessageListener>();

  constructor(readonly name: string) {
    const peers = FakeBroadcastChannel.all.get(name) ?? new Set<FakeBroadcastChannel>();
    peers.add(this);
    FakeBroadcastChannel.all.set(name, peers);
  }

  addEventListener(type: string, listener: EventListenerOrEventListenerObject): void {
    if (type !== "message") {
      return;
    }
    const fn =
      typeof listener === "function"
        ? (listener as MessageListener)
        : (listener as EventListenerObject).handleEvent.bind(listener);
    this.listeners.add(fn);
  }

  postMessage(data: unknown): void {
    const peers = FakeBroadcastChannel.all.get(this.name) ?? new Set<FakeBroadcastChannel>();
    for (const peer of peers) {
      if (peer === this) {
        continue;
      }
      const event = { data } as MessageEvent;
      peer.onmessage?.(event);
      for (const listener of peer.listeners) {
        listener(event);
      }
    }
  }

  close(): void {
    FakeBroadcastChannel.all.get(this.name)?.delete(this);
  }
}

beforeEach(() => {
  resetSessionSync();
  FakeBroadcastChannel.all.clear();
  vi.stubGlobal("BroadcastChannel", FakeBroadcastChannel);
});

afterEach(() => {
  vi.unstubAllGlobals();
  resetSessionSync();
  FakeBroadcastChannel.all.clear();
});

const orgProjectsPath = `/orgs/${DEFAULT_ORGANIZATION_ID}/projects`;

function renderAt(path: string) {
  const history = createMemoryHistory({ initialEntries: [path] });
  const router = createAppRouter(history);
  const queryClient = createQueryClient();
  const view = render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
      <Toaster />
    </QueryClientProvider>,
  );
  return { router, queryClient, ...view };
}

describe("signed-in session handling", () => {
  it("clears all cached data and goes to /login on a 401 from a signed-in page", async () => {
    const { router, queryClient } = renderAt("/");
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();
    queryClient.setQueryData(["cached-data"], "should be cleared");

    server.use(
      http.get("/api/v1/users/me", () => signedOutResponse()),
      http.get("/readyz", () =>
        HttpResponse.json(
          problem({
            status: 401,
            code: "unauthenticated",
            detail: "Authentication is required.",
            request_id: "req-expired-1",
          }),
          { status: 401 },
        ),
      ),
    );
    await expect(queryClient.fetchQuery(getReadyzOptions())).rejects.toMatchObject({
      status: 401,
      code: "unauthenticated",
      request_id: "req-expired-1",
    });

    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/login");
      expect(router.state.location.search).toEqual({ redirect: orgProjectsPath });
    });
    expect(queryClient.getQueryData(["cached-data"])).toBeUndefined();
    expect(await screen.findByRole("heading", { name: "Sign in", level: 1 })).toBeInTheDocument();
  });

  it("signs this tab out when another tab broadcasts a logout", async () => {
    const { router, queryClient } = renderAt("/");
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();
    queryClient.setQueryData(["cached-data"], "should be cleared");

    server.use(http.get("/api/v1/users/me", () => signedOutResponse()));
    const otherTab = new FakeBroadcastChannel("scytale.auth");
    otherTab.postMessage({ type: "logout" });

    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/login");
      expect(router.state.location.search).toEqual({ redirect: orgProjectsPath });
    });
    expect(queryClient.getQueryData(["cached-data"])).toBeUndefined();
  });

  it("signs out, clears the cache, broadcasts to other tabs and goes to /login", async () => {
    const user = userEvent.setup();
    const { router, queryClient } = renderAt("/");
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();
    queryClient.setQueryData(["cached-data"], "should be cleared");

    server.use(http.get("/api/v1/users/me", () => signedOutResponse()));
    const otherTab = new FakeBroadcastChannel("scytale.auth");
    const received: unknown[] = [];
    otherTab.addEventListener("message", (event) => {
      received.push((event as MessageEvent).data);
    });

    await user.click(screen.getByRole("button", { name: /User menu/i }));
    await user.click(screen.getByRole("button", { name: "Sign out" }));

    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/login");
      expect(router.state.location.search).toEqual({});
    });
    expect(queryClient.getQueryData(["cached-data"])).toBeUndefined();
    await waitFor(() => {
      expect(received).toEqual([{ type: "logout" }]);
    });
    // Only the last-used Organization ID may remain in browser storage.
    expect(storedValueCount()).toBe(1);
  });

  it("broadcasts logout and clears the cache when sign-out gets 401 for an expired session", async () => {
    const user = userEvent.setup();
    const { router, queryClient } = renderAt("/");
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();
    queryClient.setQueryData(["cached-data"], "should be cleared");

    server.use(
      http.post("/api/v1/auth/logout", () =>
        HttpResponse.json(
          problem({
            status: 401,
            code: "unauthenticated",
            detail: "Authentication is required.",
            request_id: "req-ended-1",
          }),
          { status: 401 },
        ),
      ),
      http.get("/api/v1/users/me", () => signedOutResponse()),
    );
    const otherTab = new FakeBroadcastChannel("scytale.auth");
    const received: unknown[] = [];
    otherTab.addEventListener("message", (event) => {
      received.push((event as MessageEvent).data);
    });

    await user.click(screen.getByRole("button", { name: /User menu/i }));
    await user.click(screen.getByRole("button", { name: "Sign out" }));

    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/login");
      expect(router.state.location.search).toEqual({});
    });
    expect(queryClient.getQueryData(["cached-data"])).toBeUndefined();
    await waitFor(() => {
      expect(received).toEqual([{ type: "logout" }]);
    });
    expect(await screen.findByRole("heading", { name: "Sign in", level: 1 })).toBeInTheDocument();
  });
});
