// Sample that must fail the no-raw-fetch rule: calling fetch through .call.
export async function sample(): Promise<Response> {
  return fetch.call(null, "/api/v1/instance/status");
}
