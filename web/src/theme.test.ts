import { beforeEach, describe, expect, it, vi } from "vitest";
import { seedStoredValue } from "./test/browser-storage";
import { setSystemColorScheme } from "./test/match-media";

describe("theme bootstrap script", () => {
  beforeEach(() => {
    vi.resetModules();
  });

  // The bootstrap script applies the theme as an import side effect, so each
  // test must load a fresh module instance. A static import cannot run per test.

  it("applies the stored preference before the app renders", async () => {
    seedStoredValue("scytale.theme", "dark");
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
    seedStoredValue("scytale.theme", "light");
    setSystemColorScheme("dark");
    await import("./theme");
    expect(document.documentElement.dataset.theme).toBe("light");

    setSystemColorScheme("light");
    expect(document.documentElement.dataset.theme).toBe("light");
  });

  it("keeps a chosen Light theme when storage rejects reads and writes", async () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("storage denied");
    });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("storage denied");
    });
    setSystemColorScheme("light");
    await import("./theme");
    const { chooseTheme } = await import("./lib/theme");

    chooseTheme("light");
    setSystemColorScheme("dark");
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(document.documentElement).not.toHaveClass("dark");
  });
});
