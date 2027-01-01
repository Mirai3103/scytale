// Sample that must fail the no-raw-fetch rule: fetch aliased to another name
// and called through the alias.
const load = fetch;

export async function sample(): Promise<Response> {
  return load("/api/v1/instance/status");
}
