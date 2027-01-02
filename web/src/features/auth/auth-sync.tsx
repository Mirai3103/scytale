import { useQueryClient } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import { type ReactNode, useEffect } from "react";
import { onUnauthorized, subscribeLogout } from "@/lib/session-sync";
import { isLoginPath } from "./return-path";

/**
 * Watches for session end in this tab (a 401 from a signed-in page) and in
 * other tabs (logout broadcast). Both clear cached data and go to /login with
 * the current page as the return address. The login form's own invalid
 * credentials error never reaches this path.
 */
export function AuthSync({ children }: { children: ReactNode }) {
  const router = useRouter();
  const queryClient = useQueryClient();

  useEffect(() => {
    const goToLogin = () => {
      const current = router.state.location;
      if (isLoginPath(current.pathname)) {
        return;
      }
      const redirect = current.href.startsWith("/") ? current.href : current.pathname;
      void router.navigate({ to: "/login", search: { redirect }, replace: true });
    };
    const unsubscribeUnauthorized = onUnauthorized(goToLogin);
    const unsubscribeLogout = subscribeLogout(() => {
      queryClient.clear();
      goToLogin();
    });
    return () => {
      unsubscribeUnauthorized();
      unsubscribeLogout();
    };
  }, [queryClient, router]);

  return <>{children}</>;
}
