import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { reloadPage } from "./lib/reload";
import { DEFAULT_ORGANIZATION_ID } from "./test/fixtures";

vi.mock("./lib/reload", () => ({ reloadPage: vi.fn() }));

describe("app router chunk failure", () => {
  it("shows the Reload panel inside the layout and never reloads by itself", async () => {
    vi.resetModules();
    vi.doMock("./features/organizations/projects-page", () => ({
      // The lazy loader reads this export; throwing here rejects the lazy
      // import with a browser-style chunk error, as a failed fetch would.
      get ProjectsPage() {
        throw new Error(
          "Failed to fetch dynamically imported module: http://localhost/assets/projects-page.js",
        );
      },
    }));
    try {
      // Fresh module graph so the lazily imported page picks up the failing mock.
      const [{ createAppRouter }, { createQueryClient }, { configureApiClient }] =
        await Promise.all([import("./router"), import("./app"), import("./api/client")]);
      configureApiClient();
      const router = createAppRouter(
        createMemoryHistory({
          initialEntries: [`/orgs/${DEFAULT_ORGANIZATION_ID}/projects`],
        }),
      );
      render(
        <QueryClientProvider client={createQueryClient()}>
          <RouterProvider router={router} />
        </QueryClientProvider>,
      );

      expect(
        await screen.findByRole("heading", { name: "A newer version of Scytale is available" }),
      ).toBeInTheDocument();
      // The layout stays: the error renders inside the page's <main>.
      expect(screen.getByRole("banner")).toHaveTextContent("Scytale");
      expect(screen.getByRole("button", { name: "Reload" })).toBeInTheDocument();
      expect(reloadPage).not.toHaveBeenCalled();
    } finally {
      vi.doUnmock("./features/organizations/projects-page");
    }
  });
});
