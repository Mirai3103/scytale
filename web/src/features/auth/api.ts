import { useMutation, useQuery } from "@tanstack/react-query";
import {
  getCurrentUserOptions,
  getCurrentUserQueryKey,
  loginMutation,
  logoutMutation,
} from "@/api/generated/@tanstack/react-query.gen";

/**
 * The signed-in User; a 401 means the session ended or is missing. The login
 * route opts out of the global session-expired handler because it only probes
 * whether a visitor arriving at /login is already signed in.
 */
export function useCurrentUser(options: { ignoreSessionExpiry?: boolean } = {}) {
  return useQuery({
    ...getCurrentUserOptions(),
    staleTime: 60_000,
    retry: false,
    ...(options.ignoreSessionExpiry ? { meta: { ignoreSessionExpiry: true } } : {}),
  });
}

export function useLogin() {
  return useMutation(loginMutation());
}

export function useLogout() {
  // Sign-out handles a 401 itself: the expired session still ends with a clean
  // sign-out and no return-path redirect, so the global handler must not race.
  return useMutation({
    ...logoutMutation(),
    meta: { ignoreSessionExpiry: true },
  });
}

export function currentUserQueryKey() {
  return getCurrentUserQueryKey();
}
