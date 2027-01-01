import { beforeEach, describe, expect, it, vi } from "vitest";
import { setSystemColorScheme } from "./test/match-media";

describe("theme bootstrap script", () => {
  beforeEach(() => {
    vi.resetModules();
  });

  // The bootstrap script applies the theme as an import side effect, so each
  // test must load a fresh module instance. A static import cannot run per test.

  it("applies the stored preference before the app renders", async () => {
    window.localStorage.setItem("scytale.theme", "dark");
    await import("./theme");
    expect(document.documentElement.dataset.theme).toBe("dark");
  });

  it("defaults to the system theme and follows system changes", async () => {
    setSystemColorScheme("dark");
    await import("./theme");
    expect(document.documentElement.dataset.theme).toBe("dark");

    setSystemColorScheme("light");
    expect(document.documentElement.dataset.theme).toBe("light");
  });

  it("does not follow system changes when the User chose a theme", async () => {
    window.localStorage.setItem("scytale.theme", "light");
    setSystemColorScheme("dark");
    await import("./theme");
    expect(document.documentElement.dataset.theme).toBe("light");

    setSystemColorScheme("light");
    expect(document.documentElement.dataset.theme).toBe("light");
  });
});
