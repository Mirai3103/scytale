// Sample that must fail the no-raw-fetch rule: calling fetch directly instead
// of through the generated API client.
export async function sample(): Promise<Response> {
  return fetch("/api/v1/instance/status");
}
