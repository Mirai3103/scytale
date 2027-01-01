import { getThemePreference, setThemePreference, type ThemePreference } from "./storage";

export type ResolvedTheme = "light" | "dark";

export function systemTheme(): ResolvedTheme {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return "light";
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function resolveTheme(preference: ThemePreference): ResolvedTheme {
  return preference === "system" ? systemTheme() : preference;
}

/** Apply the resolved theme to the document root. Inline styles stay CSP-allowed. */
export function applyTheme(preference: ThemePreference = getThemePreference()): ResolvedTheme {
  const theme = resolveTheme(preference);
  const root = document.documentElement;
  root.dataset.theme = theme;
  root.style.colorScheme = theme;
  return theme;
}

/** Update the stored preference and apply it immediately. */
export function chooseTheme(preference: ThemePreference): ResolvedTheme {
  setThemePreference(preference);
  return applyTheme(preference);
}
