type DarkListener = (event: MediaQueryListEvent) => void;

const darkListeners = new Set<DarkListener>();
let systemScheme: "light" | "dark" = "light";

function darkEvent(): MediaQueryListEvent {
  return {
    matches: systemScheme === "dark",
    media: "(prefers-color-scheme: dark)",
  } as MediaQueryListEvent;
}

/** Installs a controllable window.matchMedia; jsdom does not implement one. */
export function installMatchMedia(): void {
  window.matchMedia = ((query: string) => {
    const isDarkQuery = query.includes("prefers-color-scheme: dark");
    return {
      matches: isDarkQuery ? systemScheme === "dark" : false,
      media: query,
      onchange: null,
      addEventListener: (_type: string, listener: DarkListener) => {
        if (isDarkQuery) {
          darkListeners.add(listener);
        }
      },
      removeEventListener: (_type: string, listener: DarkListener) => {
        if (isDarkQuery) {
          darkListeners.delete(listener);
        }
      },
      addListener: () => {},
      removeListener: () => {},
      dispatchEvent: () => false,
    };
  }) as typeof window.matchMedia;
}

export function setSystemColorScheme(scheme: "light" | "dark"): void {
  systemScheme = scheme;
  for (const listener of darkListeners) {
    listener(darkEvent());
  }
}

export function resetMatchMedia(): void {
  systemScheme = "light";
  darkListeners.clear();
}
