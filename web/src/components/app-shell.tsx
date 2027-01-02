import { Link, Navigate, Outlet, useLocation } from "@tanstack/react-router";
import { Menu as MenuIcon, X as XIcon } from "lucide-react";
import { useState } from "react";
import type { UserBody } from "@/api/generated";
import { PageError } from "@/components/page-error";
import { PageLoading } from "@/components/page-loading";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { UserMenu } from "@/components/user-menu";
import { useCurrentUser } from "@/features/auth/api";
import { useOrganizations } from "@/features/organizations/api";
import { OrganizationSwitcher } from "@/features/organizations/organization-switcher";
import { isSessionExpired, requestIdOf } from "@/lib/problem";

function organizationIdFromPath(pathname: string): string | undefined {
  const match = /^\/orgs\/([^/]+)/.exec(pathname);
  const segment = match?.[1];
  if (segment === undefined) {
    return undefined;
  }
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

type SidebarContentProps = {
  user: UserBody;
  currentOrganizationId: string | undefined;
  projectsOrganizationId: string | undefined;
  onNavigate?: (() => void) | undefined;
};

function SidebarContent({
  user,
  currentOrganizationId,
  projectsOrganizationId,
  onNavigate,
}: SidebarContentProps) {
  return (
    <div className="flex h-full flex-col gap-3 p-3">
      <div className="flex items-center px-2 py-1">
        <Link
          to="/"
          className="rounded-sm font-heading font-semibold tracking-wide outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
        >
          Scytale
        </Link>
      </div>
      <OrganizationSwitcher currentOrganizationId={currentOrganizationId} onNavigate={onNavigate} />
      <nav aria-label="Primary" className="flex flex-1 flex-col gap-1">
        {projectsOrganizationId ? (
          <Link
            to="/orgs/$orgId/projects"
            params={{ orgId: projectsOrganizationId }}
            onClick={onNavigate}
            activeProps={{ "aria-current": "page" }}
            className="flex min-h-11 items-center rounded-md px-2 text-sm font-medium text-sidebar-foreground/80 outline-none hover:bg-sidebar-accent hover:text-sidebar-accent-foreground focus-visible:ring-3 focus-visible:ring-ring/50 data-[status=active]:bg-sidebar-accent data-[status=active]:text-sidebar-accent-foreground md:min-h-8"
          >
            Projects
          </Link>
        ) : null}
      </nav>
      <div className="mt-auto border-t border-sidebar-border pt-2">
        <UserMenu user={user} />
      </div>
    </div>
  );
}

function SignedInShell({ user, pathname }: { user: UserBody; pathname: string }) {
  const organizations = useOrganizations();
  const currentOrganizationId = organizationIdFromPath(pathname);
  const accessibleOrganization = organizations.data?.find(
    (organization) => organization.id === currentOrganizationId,
  );
  // The drawer is open only while the URL stays the same; any navigation
  // closes it.
  const [mobileOpenAtPath, setMobileOpenAtPath] = useState<string | null>(null);
  const mobileOpen = mobileOpenAtPath === pathname;

  return (
    <div className="flex min-h-screen w-full">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-[60] focus:rounded-md focus:bg-background focus:px-3 focus:py-2 focus:text-sm focus:ring-3 focus:ring-ring/50"
      >
        Skip to main content
      </a>
      <aside className="hidden w-64 shrink-0 border-r border-sidebar-border bg-sidebar text-sidebar-foreground md:flex md:flex-col">
        <SidebarContent
          user={user}
          currentOrganizationId={currentOrganizationId}
          projectsOrganizationId={accessibleOrganization?.id}
        />
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center gap-2 border-b px-4 py-2 md:hidden">
          <Dialog
            open={mobileOpen}
            onOpenChange={(open) => setMobileOpenAtPath(open ? pathname : null)}
          >
            <DialogTrigger
              render={
                <Button
                  type="button"
                  variant="outline"
                  size="icon"
                  className="size-11"
                  aria-label="Open navigation"
                />
              }
            >
              <MenuIcon aria-hidden="true" />
            </DialogTrigger>
            <DialogContent className="inset-y-0 top-0 right-auto bottom-0 left-0 h-full w-72 max-w-[85vw] translate-x-0 translate-y-0 gap-0 rounded-none p-0">
              <DialogTitle className="sr-only">Navigation</DialogTitle>
              <SidebarContent
                user={user}
                currentOrganizationId={currentOrganizationId}
                projectsOrganizationId={accessibleOrganization?.id}
                onNavigate={() => setMobileOpenAtPath(null)}
              />
              <DialogClose
                render={
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon"
                    className="absolute top-2 right-2 size-11"
                    aria-label="Close navigation"
                  />
                }
              >
                <XIcon aria-hidden="true" />
              </DialogClose>
            </DialogContent>
          </Dialog>
          <span className="font-heading font-semibold tracking-wide">Scytale</span>
        </header>
        <main
          id="main-content"
          tabIndex={-1}
          className="mx-auto flex w-full min-w-0 max-w-3xl flex-1 flex-col px-4 py-6 outline-none md:px-6 md:py-8"
        >
          <Outlet />
        </main>
      </div>
    </div>
  );
}

/**
 * Layout and guard for signed-in pages. A missing or expired session goes to
 * /login with the requested page as the return address; other failures show an
 * in-content panel with Retry.
 */
export function AppShell() {
  const currentUser = useCurrentUser();
  const location = useLocation();

  if (currentUser.isPending) {
    return <PageLoading />;
  }

  if (currentUser.isError) {
    if (isSessionExpired(currentUser.error)) {
      return <Navigate to="/login" search={{ redirect: location.href }} replace />;
    }
    return (
      <PageError
        title="Could not check your session"
        message="Scytale could not check whether you are signed in. Check your connection and try again."
        actionLabel="Retry"
        onAction={() => void currentUser.refetch()}
        requestId={requestIdOf(currentUser.error)}
      />
    );
  }

  return <SignedInShell user={currentUser.data} pathname={location.pathname} />;
}
