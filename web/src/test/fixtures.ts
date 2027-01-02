import type { InstanceStatusBody, Problem, UserBody } from "../api/generated";

/** Mock response body typed from the generated client. */
export function instanceStatus(overrides: Partial<InstanceStatusBody> = {}): InstanceStatusBody {
  return {
    initialized: false,
    bootstrap_token_required: true,
    ...overrides,
  };
}

/** Mock signed-in User typed from the generated client. */
export function currentUser(overrides: Partial<UserBody> = {}): UserBody {
  return {
    id: "0192f3a4-5b6c-7d8e-9f00-112233445566",
    name: "Ada Lovelace",
    email: "ada@example.com",
    is_instance_admin: true,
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
