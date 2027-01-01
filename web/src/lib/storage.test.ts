import { describe, expect, it, vi } from "vitest";
import { seedStoredValue, storedValueCount } from "../test/browser-storage";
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
    expect(storedValueCount()).toBe(3);
  });

  it("ignores invalid stored values and falls back to the default", () => {
    seedStoredValue(STORAGE_KEYS.theme, "neon");
    seedStoredValue(STORAGE_KEYS.sidebar, "sideways");
    seedStoredValue(STORAGE_KEYS.lastOrganizationId, "");

    expect(getThemePreference()).toBe("system");
    expect(getSidebarState()).toBe("expanded");
    expect(getLastOrganizationId()).toBe("");
  });

  it("clears a preference back to its default", () => {
    writePreference("theme", "light");
    clearPreference("theme");
    expect(readPreference("theme")).toBe("system");
  });

  it("keeps a preference in memory when storage rejects reads and writes", () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("storage denied");
    });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("storage denied");
    });

    expect(getThemePreference()).toBe("system");
    setThemePreference("light");
    expect(getThemePreference()).toBe("light");

    clearPreference("theme");
    expect(getThemePreference()).toBe("system");
  });
});
