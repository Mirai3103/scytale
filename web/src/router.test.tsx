import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { configureApiClient } from "./api/client";
import { createQueryClient } from "./app";
import { createAppRouter } from "./router";

configureApiClient();

function renderAt(path: string) {
  const router = createAppRouter(createMemoryHistory({ initialEntries: [path] }));
  return render(
    <QueryClientProvider client={createQueryClient()}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}

describe("app routing", () => {
  it("shows the Instance status on /", async () => {
    renderAt("/");
    expect(await screen.findByRole("heading", { name: "Scytale", level: 1 })).toBeInTheDocument();
    expect(await screen.findByText("This Instance is not set up yet.")).toBeInTheDocument();
  });

  it("shows the shared not-found message for unknown URLs", async () => {
    renderAt("/orgs/unknown/projects");
    expect(
      await screen.findByRole("heading", { name: "Not found, or you don't have access" }),
    ).toBeInTheDocument();
  });
});
