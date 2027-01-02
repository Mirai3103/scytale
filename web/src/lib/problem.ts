import type { FieldError, Problem } from "@/api/generated";

function isFieldError(value: unknown): value is FieldError {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  return typeof candidate.location === "string" && typeof candidate.message === "string";
}

/** Returns the RFC 9457 problem carried by an error, when present. */
export function problemOf(error: unknown): Problem | undefined {
  if (typeof error !== "object" || error === null) {
    return undefined;
  }
  const candidate = error as Record<string, unknown>;
  if (
    typeof candidate.status !== "number" ||
    typeof candidate.code !== "string" ||
    typeof candidate.detail !== "string" ||
    typeof candidate.request_id !== "string" ||
    !Array.isArray(candidate.errors) ||
    !candidate.errors.every(isFieldError)
  ) {
    return undefined;
  }
  return error as Problem;
}

/**
 * A 401 that means the User Session ended or is missing. Invalid credentials
 * on the login form use their own code and must stay on the login form.
 */
export function isSessionExpired(error: unknown): boolean {
  const problem = problemOf(error);
  return problem?.status === 401 && problem.code !== "invalid_credentials";
}

/** The request ID of a problem response, when the error carries one. */
export function requestIdOf(error: unknown): string | undefined {
  const requestId = problemOf(error)?.request_id;
  return typeof requestId === "string" && requestId.length > 0 ? requestId : undefined;
}
