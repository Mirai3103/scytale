// Biome sample: a direct fetch call must be rejected by noRestrictedGlobals.
export async function sample(): Promise<Response> {
  return fetch("/api/v1/instance/status");
}
