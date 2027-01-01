import {
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  type RouterHistory,
} from "@tanstack/react-router";
import { lazy, Suspense } from "react";
import { PageLoading } from "@/components/page-loading";
import { ThemeToggle } from "@/components/theme-toggle";
import { NotFoundPage } from "@/routes/not-found-page";
import { RouteErrorBoundary } from "@/routes/route-error-boundary";

// React.lazy is used instead of TanStack's lazyRouteComponent: the latter calls
// window.location.reload() by itself on the first module-not-found error. A
// failed chunk must reach the route error boundary, which offers Reload and
// reloads only when the User clicks it.
const InstanceStatusPage = lazy(async () => {
  const page = await import("./features/instance/instance-status-page");
  return { default: page.InstanceStatusPage };
});

function RootLayout() {
  return (
    <div className="flex min-h-screen flex-col">
      <header className="flex items-center justify-between gap-4 border-b px-6 py-3">
        <span className="font-heading font-semibold tracking-wide">Scytale</span>
        <ThemeToggle />
      </header>
      <main className="mx-auto flex w-full max-w-3xl flex-1 flex-col px-6 py-8">
        <Outlet />
      </main>
    </div>
  );
}

function InstanceStatusRoute() {
  return (
    <Suspense fallback={<PageLoading />}>
      <InstanceStatusPage />
    </Suspense>
  );
}

export function createAppRouter(history?: RouterHistory) {
  const rootRoute = createRootRoute({
    component: RootLayout,
    errorComponent: RouteErrorBoundary,
  });

  const indexRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: "/",
    component: InstanceStatusRoute,
    errorComponent: RouteErrorBoundary,
  });

  const notFoundRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: "$",
    component: NotFoundPage,
    errorComponent: RouteErrorBoundary,
  });

  return createRouter({
    routeTree: rootRoute.addChildren([indexRoute, notFoundRoute]),
    defaultErrorComponent: RouteErrorBoundary,
    ...(history ? { history } : {}),
  });
}

export const router = createAppRouter();

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
