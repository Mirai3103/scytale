// Bundled theme entry point. Loaded from index.html before the app renders so
// the first paint already matches the stored or system theme. CSP allows no
// inline scripts, so this file is the whole theme bootstrap.
import { getThemePreference } from "./lib/storage";
import { applyTheme } from "./lib/theme";

applyTheme();

const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");
darkQuery.addEventListener("change", () => {
  if (getThemePreference() === "system") {
    applyTheme();
  }
});
