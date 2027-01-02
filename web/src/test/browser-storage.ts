// Raw browser storage access for tests. Production code must use src/lib/storage.ts;
// tests live under src/test/, which the custom lint rules exempt.
export function seedStoredValue(key: string, value: string): void {
  window.localStorage.setItem(key, value);
}

export function storedValueCount(): number {
  return window.localStorage.length;
}
