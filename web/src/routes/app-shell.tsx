import { Link, Navigate, Outlet, useLocation, useParams } from "@tanstack/react-router";
import { cn } from "cn";
import { Menu as MenuIcon, X as XIcon } from "lucide-react";
import { type ReactNode, useState } from "react";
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
import { useCurrentUser } from "@/features/auth/api";
import { UserMenu } from "@/features/auth/user-menu";
import { useOrganizations } from "@/features/organizations/api";
import { OrganizationSwitcher } from "@/features/organizations/organization-switcher";
import { isSessionExpired, requestIdOf } from "@/lib/problem";

type SidebarContentProps = {
  user: UserBody;
  currentOrganizationId: string | undefined;
  projectsOrganizationId: string | undefined;
  onNavigate?: (() => void) | undefined;
  className?: string | undefined;
  headerAction?: ReactNode | undefined;
};

function SidebarContent({
  user,
  currentOrganizationId,
  projectsOrganizationId,
  onNavigate,
  className,
  headerAction,
}: SidebarContentProps) {
  return (
    <div className={cn("flex flex-col gap-3 p-3", className)}>
      <div className="flex min-h-11 items-center justify-between gap-2 px-2">
        <Link
          to="/"
          onClick={onNavigate}
          className="flex min-h-11 items-center rounded-sm px-1 font-heading font-semibold tracking-wide outline-none focus-visible:ring-3 focus-visible:ring-ring/50 md:min-h-8"
        >
          Scytale
        </Link>
        {headerAction}
      </div>
      <OrganizationSwitcher currentOrganizationId={currentOrganizationId} onNavigate={onNavigate} />
      {projectsOrganizationId ? (
        <nav aria-label="Primary" className="flex flex-1 flex-col gap-1">
          <Link
            to="/orgs/$orgId/projects"
            params={{ orgId: projectsOrganizationId }}
            onClick={onNavigate}
            activeProps={{ "aria-current": "page" }}
            className="flex min-h-11 items-center rounded-md px-2 text-sm font-medium text-sidebar-foreground/80 outline-none hover:bg-sidebar-accent hover:text-sidebar-accent-foreground focus-visible:ring-3 focus-visible:ring-ring/50 data-[status=active]:bg-sidebar-accent data-[status=active]:text-sidebar-accent-foreground md:min-h-8"
          >
            Projects
          </Link>
        </nav>
      ) : (
        <div className="flex-1" />
      )}
      <div className="mt-auto border-t border-sidebar-border pt-2">
        <UserMenu user={user} />
      </div>
    </div>
  );
}

type SignedInShellProps = {
  user: UserBody;
  pathname: string;
  currentOrganizationId: string | undefined;
};

function SignedInShell({ user, pathname, currentOrganizationId }: SignedInShellProps) {
  const organizations = useOrganizations();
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
          className="h-full"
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
            <DialogContent className="inset-y-0 top-0 right-auto bottom-0 left-0 flex h-full w-72 max-w-[85vw] translate-x-0 translate-y-0 flex-col gap-0 overflow-y-auto overscroll-contain rounded-none p-0">
              <DialogTitle className="sr-only">Navigation</DialogTitle>
              <SidebarContent
                className="min-h-full"
                user={user}
                currentOrganizationId={currentOrganizationId}
                projectsOrganizationId={accessibleOrganization?.id}
                onNavigate={() => setMobileOpenAtPath(null)}
                headerAction={
                  <DialogClose
                    render={
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        className="size-11 shrink-0"
                        aria-label="Close navigation"
                      />
                    }
                  >
                    <XIcon aria-hidden="true" />
                  </DialogClose>
                }
              />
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
  const params = useParams({ strict: false });
  const currentOrganizationId = typeof params.orgId === "string" ? params.orgId : undefined;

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

  return (
    <SignedInShell
      user={currentUser.data}
      pathname={location.pathname}
      currentOrganizationId={currentOrganizationId}
    />
  );
}
