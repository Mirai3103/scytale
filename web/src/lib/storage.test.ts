import { describe, expect, it } from "vitest";
import {
  clearPreference,
  getLastOrganizationId,
  getSidebarState,
  getThemePreference,
  readPreference,
  STORAGE_KEYS,
  setLastOrganizationId,
  setSidebarState,
  setThemePreference,
  writePreference,
} from "./storage";

describe("storage helper", () => {
  it("uses defaults when nothing is stored", () => {
    expect(getThemePreference()).toBe("system");
    expect(getSidebarState()).toBe("expanded");
    expect(getLastOrganizationId()).toBe("");
  });

  it("only knows the three allowlisted keys", () => {
    expect(Object.keys(STORAGE_KEYS).sort()).toEqual(["lastOrganizationId", "sidebar", "theme"]);
  });

  it("round-trips the theme, sidebar state and last-used Organization ID", () => {
    setThemePreference("dark");
    setSidebarState("collapsed");
    setLastOrganizationId("11111111-1111-1111-1111-111111111111");

    expect(getThemePreference()).toBe("dark");
    expect(getSidebarState()).toBe("collapsed");
    expect(getLastOrganizationId()).toBe("11111111-1111-1111-1111-111111111111");
    expect(window.localStorage.length).toBe(3);
  });

  it("ignores invalid stored values and falls back to the default", () => {
    window.localStorage.setItem(STORAGE_KEYS.theme, "neon");
    window.localStorage.setItem(STORAGE_KEYS.sidebar, "sideways");
    window.localStorage.setItem(STORAGE_KEYS.lastOrganizationId, "");

    expect(getThemePreference()).toBe("system");
    expect(getSidebarState()).toBe("expanded");
    expect(getLastOrganizationId()).toBe("");
  });

  it("clears a preference back to its default", () => {
    writePreference("theme", "light");
    clearPreference("theme");
    expect(readPreference("theme")).toBe("system");
  });
});
