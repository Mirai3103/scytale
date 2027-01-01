// Sample that must fail the no-raw-fetch rule: bracket access to fetch.
export async function sample(): Promise<Response> {
  return window["fetch"]("/api/v1/instance/status");
}
