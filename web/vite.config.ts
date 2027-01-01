import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

// In development the API server runs separately and Vite proxies /api to it.
// The dev server address can be overridden with SCYTALE_API_URL.
const apiTarget = process.env.SCYTALE_API_URL ?? "http://127.0.0.1:8080";
const webDir = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.join(webDir, "dist");

// The committed web/dist/.gitkeep keeps go:embed valid without a frontend
// build. Vite empties outDir before building, so write the placeholder back.
function keepDistPlaceholder(): Plugin {
  return {
    name: "keep-dist-placeholder",
    closeBundle() {
      fs.mkdirSync(distDir, { recursive: true });
      fs.writeFileSync(path.join(distDir, ".gitkeep"), "");
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), keepDistPlaceholder()],
  resolve: {
    alias: {
      "@": path.join(webDir, "src"),
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    assetsDir: "assets",
    sourcemap: false,
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": {
        target: apiTarget,
        changeOrigin: false,
      },
    },
  },
});
