import { describe, expect, it } from "vitest";
import { resetMatchMedia, setSystemColorScheme } from "../test/match-media";
import { getThemePreference } from "./storage";
import { applyTheme, chooseTheme, resolveTheme } from "./theme";

describe("theme helper", () => {
  it("defaults to the system theme", () => {
    expect(getThemePreference()).toBe("system");
    expect(resolveTheme("system")).toBe("light");
  });

  it("follows the system colour scheme", () => {
    setSystemColorScheme("dark");
    expect(resolveTheme("system")).toBe("dark");
    expect(applyTheme()).toBe("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(document.documentElement.style.colorScheme).toBe("dark");
    resetMatchMedia();
  });

  it("lets a stored light or dark preference override the system", () => {
    setSystemColorScheme("dark");
    expect(chooseTheme("light")).toBe("light");
    expect(getThemePreference()).toBe("light");
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(applyTheme()).toBe("light");

    chooseTheme("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(getThemePreference()).toBe("dark");
  });
});
