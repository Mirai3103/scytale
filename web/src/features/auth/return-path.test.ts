import { describe, expect, it } from "vitest";
import { safeReturnPath } from "./return-path";

describe("safeReturnPath", () => {
  it.each([
    ["/"],
    ["/orgs/0192/projects"],
    ["/orgs/0192/projects?tab=secrets#top"],
    ["/login/help"],
  ])("keeps the internal path %s", (path) => {
    expect(safeReturnPath(path)).toBe(path);
  });

  it.each([
    "https://evil.example/steal",
    "http://evil.example",
    "//evil.example/steal",
    "/\\evil.example",
    "\\\\evil.example",
    "javascript:alert(1)",
    " /orgs/1",
    "/orgs/1\r\nLocation: https://evil.example",
    "/login",
    "/login/",
    "/LOGIN",
    "/Login/",
    "/login//",
    "/login?redirect=/orgs/1",
    "/login/?redirect=/orgs/1",
  ])("refuses %s", (path) => {
    expect(safeReturnPath(path)).toBe("/");
  });

  it("falls back to / for missing values", () => {
    expect(safeReturnPath(undefined)).toBe("/");
    expect(safeReturnPath(null)).toBe("/");
    expect(safeReturnPath("")).toBe("/");
  });
});
