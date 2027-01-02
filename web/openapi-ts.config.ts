import { defineConfig } from "@hey-api/openapi-ts";

// Generates the committed TypeScript client from the committed openapi.yaml.
// The `generated` CI job regenerates it and fails when the output is stale.
//
// @hey-api/openapi-ts imports the TypeScript compiler API, which TypeScript 7
// no longer ships. The `typescript` devDependency therefore stays on 6.x for
// this generator while `typescript-7` (an alias of typescript@7) runs the
// project type check in `pnpm typecheck`. Renovate keeps `typescript` below 7;
// drop the split once the generator supports TypeScript 7.
export default defineConfig({
  input: "../openapi.yaml",
  output: {
    path: "src/api/generated",
    clean: true,
  },
  plugins: [
    "@hey-api/typescript",
    "@hey-api/sdk",
    "@hey-api/client-fetch",
    "@tanstack/react-query",
  ],
});
