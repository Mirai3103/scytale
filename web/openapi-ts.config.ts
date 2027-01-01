import { defineConfig } from "@hey-api/openapi-ts";

// Generates the committed TypeScript client from the committed openapi.yaml.
// The `generated` CI job regenerates it and fails when the output is stale.
export default defineConfig({
  input: "../openapi.yaml",
  output: {
    path: "src/api/generated",
    clean: true,
  },
  plugins: ["@hey-api/typescript", "@hey-api/sdk", "@hey-api/client-fetch"],
});
