// Biome sample: a direct localStorage reference must be rejected by
// noRestrictedGlobals.
export function sample(): string | null {
  return localStorage.getItem("scytale.theme");
}
