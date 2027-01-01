// The only module allowed to touch browser storage. Lint rejects localStorage
// anywhere else. The allowlist is fixed: theme, sidebar state and the last-used
// Organization ID.

export type ThemePreference = "system" | "light" | "dark";
export type SidebarState = "expanded" | "collapsed";

export const STORAGE_KEYS = {
  theme: "scytale.theme",
  sidebar: "scytale.sidebar",
  lastOrganizationId: "scytale.lastOrganizationId",
} as const;

export type StorageKey = keyof typeof STORAGE_KEYS;

export type StorageValues = {
  theme: ThemePreference;
  sidebar: SidebarState;
  lastOrganizationId: string;
};

const DEFAULTS: StorageValues = {
  theme: "system",
  sidebar: "expanded",
  lastOrganizationId: "",
};

const PARSERS: { [K in StorageKey]: (raw: string) => StorageValues[K] | undefined } = {
  theme: (raw) => (raw === "system" || raw === "light" || raw === "dark" ? raw : undefined),
  sidebar: (raw) => (raw === "expanded" || raw === "collapsed" ? raw : undefined),
  lastOrganizationId: (raw) => (raw.length > 0 && raw.length <= 128 ? raw : undefined),
};

function storage(): Storage | undefined {
  try {
    return window.localStorage;
  } catch {
    // Storage can be unavailable (privacy mode, disabled cookies). Preferences
    // then apply only for the current page load.
    return undefined;
  }
}

/** Read one allowed preference, falling back to its default when missing or invalid. */
export function readPreference<K extends StorageKey>(key: K): StorageValues[K] {
  const store = storage();
  if (!store) {
    return DEFAULTS[key];
  }
  let raw: string | null;
  try {
    raw = store.getItem(STORAGE_KEYS[key]);
  } catch {
    return DEFAULTS[key];
  }
  if (raw === null) {
    return DEFAULTS[key];
  }
  return PARSERS[key](raw) ?? DEFAULTS[key];
}

/** Write one allowed preference. */
export function writePreference<K extends StorageKey>(key: K, value: StorageValues[K]): void {
  const store = storage();
  if (!store) {
    return;
  }
  try {
    store.setItem(STORAGE_KEYS[key], value);
  } catch {
    // Quota or privacy errors leave the preference in memory only.
  }
}

/** Remove one allowed preference so its default applies again. */
export function clearPreference(key: StorageKey): void {
  const store = storage();
  if (!store) {
    return;
  }
  try {
    store.removeItem(STORAGE_KEYS[key]);
  } catch {
    // Ignore storage failures; the default still applies.
  }
}

export function getThemePreference(): ThemePreference {
  return readPreference("theme");
}

export function setThemePreference(theme: ThemePreference): void {
  writePreference("theme", theme);
}

export function getSidebarState(): SidebarState {
  return readPreference("sidebar");
}

export function setSidebarState(sidebar: SidebarState): void {
  writePreference("sidebar", sidebar);
}

export function getLastOrganizationId(): string {
  return readPreference("lastOrganizationId");
}

export function setLastOrganizationId(organizationId: string): void {
  writePreference("lastOrganizationId", organizationId);
}
