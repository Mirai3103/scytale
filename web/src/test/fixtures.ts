import type { InstanceStatusBody, Problem } from "../api/generated";

/** Mock response body typed from the generated client. */
export function instanceStatus(overrides: Partial<InstanceStatusBody> = {}): InstanceStatusBody {
  return {
    initialized: false,
    bootstrap_token_required: true,
    ...overrides,
  };
}

/** RFC 9457 problem body typed from the generated client. */
export function problem(overrides: Partial<Problem> = {}): Problem {
  return {
    type: "about:blank",
    title: "Internal Server Error",
    status: 500,
    detail: "An internal error occurred.",
    code: "internal_error",
    request_id: "request-id-0001",
    errors: [],
    ...overrides,
  };
}
