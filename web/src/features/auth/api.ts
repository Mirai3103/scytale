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
  return useMutation(logoutMutation());
}

export function currentUserQueryKey() {
  return getCurrentUserQueryKey();
}
