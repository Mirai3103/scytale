import { useQuery } from "@tanstack/react-query";
import { getInstanceStatusOptions } from "@/api/generated/@tanstack/react-query.gen";

/** Read the Instance status through the generated TanStack Query options. */
export function useInstanceStatus() {
  return useQuery(getInstanceStatusOptions());
}

/**
 * The generated query throws the RFC 9457 problem object directly. A network
 * failure throws something else, so read the request ID only when present.
 */
export function requestIdOf(error: unknown): string | undefined {
  if (typeof error !== "object" || error === null || !("request_id" in error)) {
    return undefined;
  }
  const { request_id: requestId } = error;
  return typeof requestId === "string" && requestId.length > 0 ? requestId : undefined;
}
