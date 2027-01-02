import { useMutation, useQuery } from "@tanstack/react-query";
import {
  getInstanceStatusOptions,
  getInstanceStatusQueryKey,
  setupInstanceMutation,
} from "@/api/generated/@tanstack/react-query.gen";

/** Read the Instance status through the generated TanStack Query options. */
export function useInstanceStatus() {
  return useQuery(getInstanceStatusOptions());
}

/** Claim a fresh Instance from the setup page. */
export function useSetupInstance() {
  return useMutation(setupInstanceMutation());
}

/** Query key of the Instance status so setup can mark the Instance initialized. */
export function instanceStatusQueryKey() {
  return getInstanceStatusQueryKey();
}
