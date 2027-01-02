import { describe, expect, it } from "vitest";
import { problem } from "@/test/fixtures";
import { applyFieldErrors } from "./form-errors";

type LoginField = "email" | "password";

describe("applyFieldErrors", () => {
  it("maps server locations onto the matching allowed fields and ignores others", () => {
    const calls: Array<{ field: LoginField; message: string }> = [];
    const applied = applyFieldErrors(
      problem({
        errors: [
          { location: "body.email", message: "email is too long" },
          { location: "body.unknown", message: "unrelated" },
          { location: "password", message: "password is required" },
        ],
      }),
      (field, error) => calls.push({ field, message: error.message }),
      { email: ["body.email", "email"], password: ["body.password", "password"] },
    );

    expect(applied).toBe(true);
    expect(calls).toEqual([
      { field: "email", message: "email is too long" },
      { field: "password", message: "password is required" },
    ]);
  });

  it("returns false and calls setError not at all when no location matches", () => {
    let calls = 0;
    const applied = applyFieldErrors(
      problem({ errors: [{ location: "query.page", message: "bad page" }] }),
      () => {
        calls += 1;
      },
      { email: ["body.email"], password: ["body.password"] },
    );
    expect(applied).toBe(false);
    expect(calls).toBe(0);
  });
});
