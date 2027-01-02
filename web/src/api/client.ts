import { client } from "./generated/client.gen";

/** Point the generated client at the current origin; the API shares the UI's origin. */
export function configureApiClient(): void {
  client.setConfig({ baseUrl: window.location.origin, credentials: "same-origin" });
}
