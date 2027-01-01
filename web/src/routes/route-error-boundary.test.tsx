import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
} from "@tanstack/react-router";
import { fireEvent, render, screen } from "@testing-library/react";
import { lazy, Suspense } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { reloadPage } from "../lib/reload";
import { RouteErrorBoundary } from "./route-error-boundary";

vi.mock("../lib/reload", () => ({ reloadPage: vi.fn() }));

afterEach(() => {
  vi.useRealTimers();
  vi.mocked(reloadPage).mockClear();
});

const BrokenPage = lazy(async () => {
  throw new Error("Failed to fetch dynamically imported module: /assets/x.js");
});

function BrokenRoute() {
  return (
    <Suspense fallback={<div role="status">Loading page</div>}>
      <BrokenPage />
    </Suspense>
  );
}

function Layout() {
  return (
    <div>
      <header>
        <span>Scytale</span>
      </header>
      <main>
        <Outlet />
      </main>
    </div>
  );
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

  it("shows the reload panel inside the layout when a lazy route chunk fails", async () => {
    const rootRoute = createRootRoute({
      component: Layout,
      errorComponent: RouteErrorBoundary,
    });
    const brokenRoute = createRoute({
      getParentRoute: () => rootRoute,
      path: "/",
      component: BrokenRoute,
      errorComponent: RouteErrorBoundary,
    });
    const router = createRouter({
      routeTree: rootRoute.addChildren([brokenRoute]),
      history: createMemoryHistory({ initialEntries: ["/"] }),
    });

    render(<RouterProvider router={router} />);

    expect(
      await screen.findByRole("heading", { name: "A newer version of Scytale is available" }),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reload" })).toBeInTheDocument();
    // The header stays: the error renders inside the page's <main>, not over it.
    expect(screen.getByRole("banner")).toHaveTextContent("Scytale");
    expect(reloadPage).not.toHaveBeenCalled();
  });
});
