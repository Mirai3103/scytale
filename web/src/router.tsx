import {
  createRootRoute,
  createRoute,
  createRouter,
  Navigate,
  Outlet,
  type RegisteredRouter,
  type RouterHistory,
  useRouterState,
} from "@tanstack/react-router";
import { lazy, type ReactNode, Suspense } from "react";
import { NotFoundPage } from "@/components/not-found-page";
import { PageError } from "@/components/page-error";
import { PageLoading } from "@/components/page-loading";
import { useCurrentUser } from "@/features/auth/api";
import { AuthSync } from "@/features/auth/auth-sync";
import { safeReturnPath } from "@/features/auth/return-path";
import { useInstanceStatus } from "@/features/instance/api";
import { requestIdOf } from "@/lib/problem";
import { AppShell } from "@/routes/app-shell";
import { RouteErrorBoundary } from "@/routes/route-error-boundary";

// React.lazy is used instead of TanStack's lazyRouteComponent: the latter calls
// window.location.reload() by itself on the first module-not-found error. A
// failed chunk must reach the route error boundary, which offers Reload and
// reloads only when the User clicks it.
const LandingPage = lazy(async () => {
  const page = await import("./features/organizations/landing-page");
  return { default: page.LandingPage };
});

const ProjectsPage = lazy(async () => {
  const page = await import("./features/organizations/projects-page");
  return { default: page.ProjectsPage };
});

const LoginPage = lazy(async () => {
  const page = await import("./features/auth/login-page");
  return { default: page.LoginPage };
});

const SetupPage = lazy(async () => {
  const page = await import("./features/instance/setup-page");
  return { default: page.SetupPage };
});

type LoginSearch = { redirect?: string };

function CenteredPage({ children }: { children: ReactNode }) {
  return (
    <main className="flex min-h-screen items-start justify-center px-6 py-12">{children}</main>
  );
}

function RootLayout() {
  const status = useInstanceStatus();
  const pathname = useRouterState({ select: (state) => state.location.pathname });

  if (status.isPending) {
    return (
      <CenteredPage>
        <PageLoading />
      </CenteredPage>
    );
  }
  if (status.isError) {
    return (
      <CenteredPage>
        <PageError
          title="Could not check the Instance status"
          message="Scytale could not read whether this Instance is set up. Check your connection and try again."
          actionLabel="Retry"
          onAction={() => {
            void status.refetch();
          }}
          requestId={requestIdOf(status.error)}
        />
      </CenteredPage>
    );
  }
  if (!status.data.initialized) {
    if (pathname !== "/setup") {
      return <Navigate to="/setup" replace />;
    }
    return <Outlet />;
  }
  if (pathname === "/setup") {
    return <Navigate to="/" replace />;
  }
  return (
    <AuthSync>
      <Outlet />
    </AuthSync>
  );
}

function SetupRoute() {
  return (
    <Suspense fallback={<PageLoading />}>
      <SetupPage />
    </Suspense>
  );
}

function LandingRoute() {
  return (
    <Suspense fallback={<PageLoading />}>
      <LandingPage />
    </Suspense>
  );
}

function ProjectsRoute() {
  const { orgId } = projectsRoute.useParams();
  return (
    <Suspense fallback={<PageLoading />}>
      <ProjectsPage organizationId={orgId} />
    </Suspense>
  );
}

const rootRoute = createRootRoute({
  component: RootLayout,
  errorComponent: RouteErrorBoundary,
});

const setupRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/setup",
  component: SetupRoute,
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
  component: AppShell,
});

const indexRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: "/",
  component: LandingRoute,
  errorComponent: RouteErrorBoundary,
});

const projectsRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: "/orgs/$orgId/projects",
  component: ProjectsRoute,
  errorComponent: RouteErrorBoundary,
});

const notFoundRoute = createRoute({
  getParentRoute: () => authenticatedRoute,
  path: "$",
  component: NotFoundPage,
  errorComponent: RouteErrorBoundary,
});

const routeTree = rootRoute.addChildren([
  setupRoute,
  loginRoute,
  authenticatedRoute.addChildren([indexRoute, projectsRoute, notFoundRoute]),
]);

export function createAppRouter(history?: RouterHistory) {
  return createRouter({
    routeTree,
    defaultErrorComponent: RouteErrorBoundary,
    defaultPreloadStaleTime: 0,
    ...(history ? { history } : {}),
  });
}

export const router = createAppRouter();

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
