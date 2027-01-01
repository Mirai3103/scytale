// Sample proving a nested generated/ directory is still linted.
export async function sample(): Promise<Response> {
  return fetch("/api/v1/instance/status");
}
