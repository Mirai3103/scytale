import { queryOptions, useQuery } from "@tanstack/react-query";
import { type ApiRequestError, fetchInstanceStatus } from "../../api/client";

export const instanceStatusQueryKey = ["instance", "status"] as const;

export function instanceStatusQueryOptions() {
  return queryOptions({
    queryKey: instanceStatusQueryKey,
    queryFn: fetchInstanceStatus,
  });
}

export function useInstanceStatus() {
  return useQuery(instanceStatusQueryOptions());
}

export function requestIdOf(error: unknown): string | undefined {
  const problem = (error as ApiRequestError | undefined)?.problem;
  return problem?.request_id ? problem.request_id : undefined;
}
