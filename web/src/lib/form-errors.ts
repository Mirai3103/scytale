import type { Problem } from "@/api/generated";

export type FieldErrorSetter<TField extends string> = (
  field: TField,
  error: { type: "server"; message: string },
) => void;

/**
 * Maps RFC 9457 validation error locations onto form fields. allowedFields
 * lists the accepted server locations for each form field; errors at other
 * locations are ignored. Returns whether any field error was applied.
 */
export function applyFieldErrors<TField extends string>(
  problem: Problem,
  setError: FieldErrorSetter<TField>,
  allowedFields: Record<TField, readonly string[]>,
): boolean {
  const fields = Object.keys(allowedFields) as TField[];
  let applied = false;
  for (const fieldError of problem.errors) {
    const field = fields.find((name) => allowedFields[name].includes(fieldError.location));
    if (field === undefined) {
      continue;
    }
    setError(field, { type: "server", message: fieldError.message });
    applied = true;
  }
  return applied;
}
