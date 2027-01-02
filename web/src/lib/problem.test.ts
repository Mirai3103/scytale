import { describe, expect, it } from "vitest";
import { problem } from "@/test/fixtures";
import { isSessionExpired, problemOf, requestIdOf } from "./problem";

describe("problemOf", () => {
  it("returns a well-formed problem", () => {
    const valid = problem({ request_id: "req-1" });
    expect(problemOf(valid)).toBe(valid);
    expect(requestIdOf(valid)).toBe("req-1");
  });

  it("returns undefined for malformed objects including a missing errors array", () => {
    const valid = problem();
    const { errors: _errors, ...withoutErrors } = valid;
    expect(problemOf(new Error("network"))).toBeUndefined();
    expect(problemOf(null)).toBeUndefined();
    expect(problemOf(withoutErrors)).toBeUndefined();
    expect(problemOf({ ...valid, errors: "not-an-array" })).toBeUndefined();
    expect(problemOf({ ...valid, errors: undefined })).toBeUndefined();
    expect(problemOf({ ...valid, errors: [null] })).toBeUndefined();
    expect(problemOf({ ...valid, errors: [[]] })).toBeUndefined();
    expect(problemOf({ ...valid, errors: [{ location: "body.email" }] })).toBeUndefined();
    expect(problemOf({ ...valid, errors: [{ location: 1, message: "bad" }] })).toBeUndefined();
    expect(
      problemOf({ ...valid, errors: [{ location: "body.email", message: 2 }] }),
    ).toBeUndefined();
  });
});

describe("isSessionExpired", () => {
  it("treats a 401 without invalid_credentials as an ended session", () => {
    expect(isSessionExpired(problem({ status: 401, code: "unauthenticated" }))).toBe(true);
  });

  it("does not treat wrong credentials or other failures as an ended session", () => {
    expect(isSessionExpired(problem({ status: 401, code: "invalid_credentials" }))).toBe(false);
    expect(isSessionExpired(problem({ status: 403, code: "forbidden" }))).toBe(false);
    expect(isSessionExpired(new Error("network"))).toBe(false);
  });
});
