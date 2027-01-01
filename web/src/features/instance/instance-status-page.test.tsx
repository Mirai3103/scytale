import { QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { describe, expect, it } from "vitest";
import { configureApiClient } from "../../api/client";
import { createQueryClient } from "../../app";
import { instanceStatus, problem } from "../../test/fixtures";
import { server } from "../../test/server";
import { InstanceStatusPage } from "./instance-status-page";

configureApiClient();

function renderPage() {
  return render(
    <QueryClientProvider client={createQueryClient()}>
      <InstanceStatusPage />
    </QueryClientProvider>,
  );
}

describe("InstanceStatusPage", () => {
  it("says when the Instance has not been set up yet", async () => {
    server.use(
      http.get("/api/v1/instance/status", () =>
        HttpResponse.json(instanceStatus({ initialized: false, bootstrap_token_required: true })),
      ),
    );
    renderPage();
    expect(await screen.findByText("This Instance is not set up yet.")).toBeInTheDocument();
    expect(screen.getByText("Initialized").nextElementSibling).toHaveTextContent("No");
    expect(
      screen.getByText("Bootstrap token required for setup").nextElementSibling,
    ).toHaveTextContent("Yes");
  });

  it("says when the Instance has been set up", async () => {
    server.use(
      http.get("/api/v1/instance/status", () =>
        HttpResponse.json(instanceStatus({ initialized: true, bootstrap_token_required: false })),
      ),
    );
    renderPage();
    expect(
      await screen.findByText("This Instance is set up and ready to use."),
    ).toBeInTheDocument();
    expect(screen.getByText("Initialized").nextElementSibling).toHaveTextContent("Yes");
    expect(
      screen.getByText("Bootstrap token required for setup").nextElementSibling,
    ).toHaveTextContent("No");
  });

  it("shows an in-content panel with Retry when the status request fails", async () => {
    server.use(
      http.get("/api/v1/instance/status", () =>
        HttpResponse.json(problem({ request_id: "req-retry-1" }), { status: 500 }),
      ),
    );
    const user = userEvent.setup();
    renderPage();

    expect(
      await screen.findByRole("heading", { name: "Could not load the Instance status" }),
    ).toBeInTheDocument();
    expect(screen.getByText("req-retry-1")).toBeInTheDocument();

    server.use(
      http.get("/api/v1/instance/status", () =>
        HttpResponse.json(instanceStatus({ initialized: true })),
      ),
    );
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(
      await screen.findByText("This Instance is set up and ready to use."),
    ).toBeInTheDocument();
    await waitFor(() => {
      expect(
        screen.queryByRole("heading", { name: "Could not load the Instance status" }),
      ).not.toBeInTheDocument();
    });
  });
});
