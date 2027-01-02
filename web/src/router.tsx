import {
  createRootRoute,
  createRoute,
  createRouter,
  Navigate,
  Outlet,
  type RegisteredRouter,
  type RouterHistory,
} from "@tanstack/react-router";
import { lazy, Suspense } from "react";
import { PageLoading } from "@/components/page-loading";
import { useCurrentUser } from "@/features/auth/api";
import { AuthSync } from "@/features/auth/auth-sync";
import { AuthenticatedLayout } from "@/features/auth/authenticated-layout";
import { safeReturnPath } from "@/features/auth/return-path";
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

const LoginPage = lazy(async () => {
  const page = await import("./features/auth/login-page");
  return { default: page.LoginPage };
});

type LoginSearch = { redirect?: string };

function RootLayout() {
  return (
    <AuthSync>
      <Outlet />
    </AuthSync>
  );
}

function InstanceStatusRoute() {
  return (
    <Suspense fallback={<PageLoading />}>
      <InstanceStatusPage />
    </Suspense>
  );
}

const rootRoute = createRootRoute({
  component: RootLayout,
  errorComponent: RouteErrorBoundary,
});

function LoginRoute() {
  const search = loginRoute.useSearch();
  const currentUser = useCurrentUser({ ignoreSessionExpiry: true });
  if (currentUser.isPending) {
    return <PageLoading />;
  }
  if (currentUser.isSuccess) {
    return (
      <Navigate<RegisteredRouter, string, string> href={safeReturnPath(search.redirect)} replace />
    );
  }
  return (
    <Suspense fallback={<PageLoading />}>
      <LoginPage />
    </Suspense>
  );
}

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/login",
  validateSearch: (search: Record<string, unknown>): LoginSearch => {
    const redirect = typeof search.redirect === "string" ? search.redirect : undefined;
    return redirect === undefined ? {} : { redirect };
  },
  component: LoginRoute,
  errorComponent: RouteErrorBoundary,
});

const authenticatedRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: "authenticated",
  component: AuthenticatedLayout,
});

const indexRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: "/",
  component: InstanceStatusRoute,
  errorComponent: RouteErrorBoundary,
});

const notFoundRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: "$",
  component: NotFoundPage,
  errorComponent: RouteErrorBoundary,
});

const routeTree = rootRoute.addChildren([
  loginRoute,
  authenticatedRoute.addChildren([indexRoute, notFoundRoute]),
]);

export function createAppRouter(history?: RouterHistory) {
  return createRouter({
    routeTree,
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
