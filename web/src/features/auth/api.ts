import { useMutation, useQuery } from "@tanstack/react-query";
import {
  getCurrentUserOptions,
  getCurrentUserQueryKey,
  loginMutation,
  logoutMutation,
} from "@/api/generated/@tanstack/react-query.gen";

/** The signed-in User; a 401 means the session ended or is missing. */
export function useCurrentUser() {
  return useQuery({ ...getCurrentUserOptions(), staleTime: 60_000, retry: false });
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
