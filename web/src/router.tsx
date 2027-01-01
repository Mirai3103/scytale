import {
  createRootRoute,
  createRoute,
  createRouter,
  lazyRouteComponent,
  Outlet,
  type RouterHistory,
} from "@tanstack/react-router";
import { ThemeToggle } from "./components/theme-toggle";
import { NotFoundPage } from "./routes/not-found-page";
import { RouteErrorBoundary } from "./routes/route-error-boundary";

function RootLayout() {
  return (
    <div className="app">
      <header className="app-header">
        <span className="app-brand">Scytale</span>
        <ThemeToggle />
      </header>
      <main className="app-main">
        <Outlet />
      </main>
    </div>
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
    component: lazyRouteComponent(
      () => import("./features/instance/instance-status-page"),
      "InstanceStatusPage",
    ),
  });

  const notFoundRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: "$",
    component: NotFoundPage,
  });

  return createRouter({
    routeTree: rootRoute.addChildren([indexRoute, notFoundRoute]),
    ...(history ? { history } : {}),
  });
}

export const router = createAppRouter();

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
