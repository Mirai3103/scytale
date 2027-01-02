import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { describe, expect, it } from "vitest";
import { getLastOrganizationId } from "@/lib/storage";
import { seedStoredValue } from "@/test/browser-storage";
import { DEFAULT_ORGANIZATION_ID, organization, problem } from "@/test/fixtures";
import { renderAppAt } from "@/test/render-app";
import { server } from "@/test/server";

const zeta = organization({
  id: "0192f3a4-5b6c-7d8e-9f00-000000000099",
  slug: "zeta-labs",
  name: "Zeta Labs",
});

function overrideOrganizations(organizations = [organization(), zeta]) {
  server.use(
    http.get("/api/v1/organizations", () => HttpResponse.json(organizations)),
    http.get("/api/v1/organizations/:organizationId", ({ params }) => {
      const found = organizations.find((item) => item.id === params.organizationId);
      if (found) {
        return HttpResponse.json(found);
      }
      return HttpResponse.json(
        problem({
          status: 404,
          code: "not_found",
          title: "Not Found",
          detail: "The Organization was not found.",
        }),
        { status: 404 },
      );
    }),
  );
}

describe("Organization landing page", () => {
  it("opens the first Organization's Projects page when no last-used Organization is stored", async () => {
    const { router } = renderAppAt("/");
    await waitFor(() => {
      expect(router.state.location.pathname).toBe(`/orgs/${DEFAULT_ORGANIZATION_ID}/projects`);
    });
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();
    expect(screen.getByText("No projects yet")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /create/i })).not.toBeInTheDocument();
    await waitFor(() => {
      expect(getLastOrganizationId()).toBe(DEFAULT_ORGANIZATION_ID);
    });
  });

  it("opens the last-used Organization when the caller still belongs to it", async () => {
    overrideOrganizations();
    seedStoredValue("scytale.lastOrganizationId", zeta.id);
    const { router } = renderAppAt("/");
    await waitFor(() => {
      expect(router.state.location.pathname).toBe(`/orgs/${zeta.id}/projects`);
    });
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Organization switcher/i })).toHaveTextContent(
      "Zeta Labs",
    );
    expect(getLastOrganizationId()).toBe(zeta.id);
  });

  it("falls back to the first Organization when the stored Organization is no longer a membership", async () => {
    overrideOrganizations();
    seedStoredValue("scytale.lastOrganizationId", "0192f3a4-5b6c-7d8e-9f00-00000000dead");
    const { router } = renderAppAt("/");
    await waitFor(() => {
      expect(router.state.location.pathname).toBe(`/orgs/${DEFAULT_ORGANIZATION_ID}/projects`);
    });
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();
    await waitFor(() => {
      expect(getLastOrganizationId()).toBe(DEFAULT_ORGANIZATION_ID);
    });
  });

  it("shows the no access yet page when the caller belongs to no Organization", async () => {
    overrideOrganizations([]);
    const { router } = renderAppAt("/");
    expect(
      await screen.findByRole("heading", { name: "No access yet", level: 1 }),
    ).toBeInTheDocument();
    expect(router.state.location.pathname).toBe("/");
    expect(
      screen.queryByRole("button", { name: /Organization switcher/i }),
    ).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /User menu/i })).toBeInTheDocument();
  });

  it("shows the shared not-found page for an Organization the caller does not belong to", async () => {
    const { router } = renderAppAt("/orgs/0192f3a4-5b6c-7d8e-9f00-00000000beef/projects");
    expect(
      await screen.findByRole("heading", { name: "Not found, or you don't have access" }),
    ).toBeInTheDocument();
    expect(router.state.location.pathname).toBe(
      "/orgs/0192f3a4-5b6c-7d8e-9f00-00000000beef/projects",
    );
    expect(getLastOrganizationId()).toBe("");
  });

  it("shows the same not-found page when the Organization ID is malformed", async () => {
    server.use(
      http.get("/api/v1/organizations/:organizationId", () =>
        HttpResponse.json(
          problem({
            status: 400,
            code: "bad_request",
            title: "Bad Request",
            detail: "The Organization ID is malformed.",
          }),
          { status: 400 },
        ),
      ),
    );
    renderAppAt("/orgs/not-a-uuid/projects");
    expect(
      await screen.findByRole("heading", { name: "Not found, or you don't have access" }),
    ).toBeInTheDocument();
  });

  it("shows a retryable error panel with the request ID when Organizations cannot load", async () => {
    const user = userEvent.setup();
    server.use(
      http.get("/api/v1/organizations", () =>
        HttpResponse.json(problem({ request_id: "req-orgs-1" }), { status: 500 }),
      ),
    );
    renderAppAt("/");
    expect(
      await screen.findByRole("heading", { name: "Could not load your Organizations" }),
    ).toBeInTheDocument();
    expect(screen.getByText("req-orgs-1")).toBeInTheDocument();

    overrideOrganizations([organization()]);
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();
  });
});
