import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { reloadPage } from "./lib/reload";

vi.mock("./lib/reload", () => ({ reloadPage: vi.fn() }));

describe("app router chunk failure", () => {
  it("shows the Reload panel inside the layout and never reloads by itself", async () => {
    vi.resetModules();
    vi.doMock("./features/instance/instance-status-page", () => ({
      // The lazy loader reads this export; throwing here rejects the lazy
      // import with a browser-style chunk error, as a failed fetch would.
      get InstanceStatusPage() {
        throw new Error(
          "Failed to fetch dynamically imported module: http://localhost/assets/instance-status-page.js",
        );
      },
    }));
    try {
      // Fresh module graph so the lazily imported page picks up the failing mock.
      const [{ createAppRouter }, { createQueryClient }, { configureApiClient }] =
        await Promise.all([import("./router"), import("./app"), import("./api/client")]);
      configureApiClient();
      const router = createAppRouter(createMemoryHistory({ initialEntries: ["/"] }));
      render(
        <QueryClientProvider client={createQueryClient()}>
          <RouterProvider router={router} />
        </QueryClientProvider>,
      );

      expect(
        await screen.findByRole("heading", { name: "A newer version of Scytale is available" }),
      ).toBeInTheDocument();
      // The header stays: the error renders inside the page's <main>.
      expect(screen.getByRole("banner")).toHaveTextContent("Scytale");
      expect(screen.getByRole("button", { name: "Reload" })).toBeInTheDocument();
      expect(reloadPage).not.toHaveBeenCalled();
    } finally {
      vi.doUnmock("./features/instance/instance-status-page");
    }
  });
});
