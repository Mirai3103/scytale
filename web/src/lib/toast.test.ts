import { afterEach, describe, expect, it } from "vitest";
import { clearToasts, dismissToastsByTitle, getToasts, MAX_TOASTS, showToast } from "./toast";

afterEach(() => {
  clearToasts();
});

describe("toast store", () => {
  it("replaces a toast with the same title so repeated failures keep one copyable request ID", () => {
    showToast({ title: "Sign in failed", requestId: "req-1" });
    showToast({ title: "Sign in failed", requestId: "req-2" });
    expect(getToasts()).toHaveLength(1);
    expect(getToasts()[0]?.requestId).toBe("req-2");
  });

  it("caps the stacked toasts and drops the oldest", () => {
    for (let index = 1; index <= MAX_TOASTS + 2; index += 1) {
      showToast({ title: `Failure ${index}`, requestId: `req-${index}` });
    }
    expect(getToasts().map((toast) => toast.title)).toEqual([
      "Failure 3",
      "Failure 4",
      "Failure 5",
      "Failure 6",
    ]);
  });

  it("dismisses every toast with one title", () => {
    showToast({ title: "Sign in failed", requestId: "req-1" });
    showToast({ title: "Sign out failed", requestId: "req-2" });
    dismissToastsByTitle("Sign in failed");
    expect(getToasts().map((toast) => toast.title)).toEqual(["Sign out failed"]);
  });
});
