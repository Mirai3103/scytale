import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { describe, expect, it } from "vitest";
import { getLastOrganizationId, getThemePreference } from "@/lib/storage";
import { DEFAULT_ORGANIZATION_ID, organization, problem } from "@/test/fixtures";
import { renderAppAt } from "@/test/render-app";
import { server } from "@/test/server";

const zeta = organization({
  id: "0192f3a4-5b6c-7d8e-9f00-000000000099",
  slug: "zeta-labs",
  name: "Zeta Labs",
});

function overrideTwoOrganizations() {
  const organizations = [organization(), zeta];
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

describe("app shell", () => {
  it("has one sidebar with the Organization switcher, working navigation and the User menu", async () => {
    renderAppAt("/");
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();

    const nav = screen.getByRole("navigation", { name: "Primary" });
    expect(
      within(nav)
        .getAllByRole("link")
        .map((link) => link.textContent?.trim()),
    ).toEqual(["Projects"]);

    expect(screen.getByRole("button", { name: /Organization switcher/i })).toHaveTextContent(
      "Acme Corp",
    );

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /User menu/i }));
    const menu = await screen.findByRole("dialog", { name: "Ada Lovelace" });
    expect(within(menu).getByText("ada@example.com")).toBeInTheDocument();
    expect(within(menu).getByRole("group", { name: "Theme" })).toBeInTheDocument();
    expect(within(menu).getByRole("button", { name: "Sign out" })).toBeInTheDocument();

    await user.click(within(menu).getByRole("button", { name: "Dark" }));
    expect(getThemePreference()).toBe("dark");
    expect(document.documentElement).toHaveClass("dark");
  });

  it("switches Organizations from the switcher, updates the URL and remembers the choice", async () => {
    overrideTwoOrganizations();
    const user = userEvent.setup();
    const { router } = renderAppAt("/");
    await waitFor(() => {
      expect(router.state.location.pathname).toBe(`/orgs/${DEFAULT_ORGANIZATION_ID}/projects`);
    });
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();

    const trigger = screen.getByRole("button", { name: /Organization switcher/i });
    trigger.focus();
    await user.keyboard("{Enter}");
    const menu = await screen.findByRole("menu");
    const option = within(menu).getByRole("menuitemradio", { name: /Zeta Labs/ });
    expect(within(menu).getByRole("menuitemradio", { name: /Acme Corp/ })).toHaveAttribute(
      "aria-checked",
      "true",
    );
    await user.click(option);

    await waitFor(() => {
      expect(router.state.location.pathname).toBe(`/orgs/${zeta.id}/projects`);
    });
    expect(getLastOrganizationId()).toBe(zeta.id);
    await waitFor(() => {
      expect(screen.getByRole("button", { name: /Organization switcher/i })).toHaveTextContent(
        "Zeta Labs",
      );
    });
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();
  });

  it("shows no working navigation for an Organization the caller cannot access", async () => {
    renderAppAt("/orgs/0192f3a4-5b6c-7d8e-9f00-00000000beef/projects");
    expect(
      await screen.findByRole("heading", { name: "Not found, or you don't have access" }),
    ).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Primary" });
    expect(within(nav).queryAllByRole("link")).toEqual([]);
  });
});
