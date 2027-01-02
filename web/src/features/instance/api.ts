import { useQuery } from "@tanstack/react-query";
import { getInstanceStatusOptions } from "@/api/generated/@tanstack/react-query.gen";

/** Read the Instance status through the generated TanStack Query options. */
export function useInstanceStatus() {
  return useQuery(getInstanceStatusOptions());
}
