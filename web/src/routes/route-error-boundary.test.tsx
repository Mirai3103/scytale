import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  lazyRouteComponent,
  Outlet,
  RouterProvider,
} from "@tanstack/react-router";
import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { reloadPage } from "../lib/reload";
import { RouteErrorBoundary } from "./route-error-boundary";

vi.mock("../lib/reload", () => ({ reloadPage: vi.fn() }));

afterEach(() => {
  vi.useRealTimers();
  vi.mocked(reloadPage).mockClear();
});

function queryClient() {
  return new QueryClient({ defaultOptions: { queries: { retry: false } } });
}

describe("RouteErrorBoundary", () => {
  it("offers a reload for a failed chunk load and never reloads by itself", () => {
    vi.useFakeTimers();
    render(
      <RouteErrorBoundary
        error={new Error("Failed to fetch dynamically imported module: /assets/page-abc.js")}
        reset={vi.fn()}
      />,
    );

    vi.advanceTimersByTime(60_000);
    expect(reloadPage).not.toHaveBeenCalled();

    const reload = screen.getByRole("button", { name: "Reload" });
    fireEvent.click(reload);
    expect(reloadPage).toHaveBeenCalledTimes(1);
  });

  it("offers Retry for other page load failures and calls reset", () => {
    const reset = vi.fn();
    render(<RouteErrorBoundary error={new Error("boom")} reset={reset} />);
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(reset).toHaveBeenCalledTimes(1);
    expect(reloadPage).not.toHaveBeenCalled();
  });

  it("shows the reload panel when a lazy route chunk fails to load", async () => {
    const rootRoute = createRootRoute({
      component: () => <Outlet />,
      errorComponent: RouteErrorBoundary,
    });
    const brokenRoute = createRoute({
      getParentRoute: () => rootRoute,
      path: "/",
      component: lazyRouteComponent(
        () =>
          Promise.reject(new Error("Failed to fetch dynamically imported module: /assets/x.js")),
        "Missing",
      ),
    });
    const router = createRouter({
      routeTree: rootRoute.addChildren([brokenRoute]),
      history: createMemoryHistory({ initialEntries: ["/"] }),
    });

    render(
      <QueryClientProvider client={queryClient()}>
        <RouterProvider router={router} />
      </QueryClientProvider>,
    );

    expect(
      await screen.findByRole("heading", { name: "A newer version of Scytale is available" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reload" })).toBeInTheDocument();
    expect(reloadPage).not.toHaveBeenCalled();
  });
});
