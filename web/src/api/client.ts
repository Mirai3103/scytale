import { client } from "./generated/client.gen";
import { getInstanceStatus } from "./generated/sdk.gen";
import type { InstanceStatusBody } from "./generated/types.gen";

/** Point the generated client at the current origin; the API shares the UI's origin. */
export function configureApiClient(): void {
  client.setConfig({ baseUrl: window.location.origin });
}

/** Error raised by an API operation, carrying the RFC 9457 problem for display. */
export class ApiRequestError extends Error {
  readonly problem: { detail?: string; request_id?: string };

  constructor(problem: { detail?: string; request_id?: string }) {
    super(problem.detail ?? "The request could not be completed.");
    this.name = "ApiRequestError";
    this.problem = problem;
  }
}

/** Read whether the Instance has been set up. */
export async function fetchInstanceStatus(): Promise<InstanceStatusBody> {
  const { data, error } = await getInstanceStatus({ client });
  if (error || !data) {
    throw new ApiRequestError(error ?? { detail: "The request returned no data." });
  }
  return data;
}
