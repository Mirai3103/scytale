import { useQueryClient } from "@tanstack/react-query";
import { Navigate, Outlet, useLocation, useRouter } from "@tanstack/react-router";
import { PageError } from "@/components/page-error";
import { PageLoading } from "@/components/page-loading";
import { ThemeToggle } from "@/components/theme-toggle";
import { Button } from "@/components/ui/button";
import { isSessionExpired, problemOf, requestIdOf } from "@/lib/problem";
import { broadcastLogout } from "@/lib/session-sync";
import { showToast } from "@/lib/toast";
import { useCurrentUser, useLogout } from "./api";

function SignOutButton() {
  const mutation = useLogout();
  const queryClient = useQueryClient();
  const router = useRouter();

  async function finishSignOut() {
    queryClient.clear();
    broadcastLogout();
    await router.navigate({ to: "/login", search: {}, replace: true });
  }

  async function signOut() {
    let sessionEnded = false;
    try {
      await mutation.mutateAsync({});
      sessionEnded = true;
    } catch (error) {
      if (isSessionExpired(error)) {
        sessionEnded = true;
      } else {
        const problem = problemOf(error);
        showToast({
          title: "Sign out failed",
          message: problem?.detail ?? "Check your connection and try again.",
          ...(problem ? { requestId: problem.request_id } : {}),
        });
      }
    }
    if (sessionEnded) {
      await finishSignOut();
    }
  }

  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      onClick={() => void signOut()}
      disabled={mutation.isPending}
    >
      Sign out
    </Button>
  );
}

/**
 * Layout and guard for signed-in pages. A missing or expired session goes to
 * /login with the requested page as the return address; other failures show an
 * in-content panel with Retry.
 */
export function AuthenticatedLayout() {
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

  return (
    <div className="flex min-h-screen flex-col">
      <header className="flex items-center justify-between gap-4 border-b px-6 py-3">
        <span className="font-heading font-semibold tracking-wide">Scytale</span>
        <div className="flex items-center gap-3">
          <SignOutButton />
          <ThemeToggle />
        </div>
      </header>
      <main className="mx-auto flex w-full max-w-3xl flex-1 flex-col px-6 py-8">
        <Outlet />
      </main>
    </div>
  );
}
