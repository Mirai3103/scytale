import { screen, waitFor, within } from "@testing-library/react";
import userEvent, { type UserEvent } from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { configureApiClient } from "@/api/client";
import { clearToasts } from "@/lib/toast";
import { currentUser, DEFAULT_ORGANIZATION_ID, instanceStatus, problem } from "@/test/fixtures";
import { renderAppAt } from "@/test/render-app";
import { server, signedOutResponse } from "@/test/server";

configureApiClient();

const setupPath = "/api/v1/instance/setup";

function uninitialized(tokenRequired = true) {
  server.use(
    http.get("/api/v1/instance/status", () =>
      HttpResponse.json(
        instanceStatus({ initialized: false, bootstrap_token_required: tokenRequired }),
      ),
    ),
  );
}

async function fillForm(user: UserEvent, token?: string) {
  await user.type(await screen.findByLabelText("Name"), "Ada Lovelace");
  await user.type(screen.getByLabelText("Email"), "ada@example.com");
  await user.type(screen.getByLabelText("Password"), "bootstrap password 1");
  await user.type(screen.getByLabelText("Organization name"), "Acme Corp");
  if (token !== undefined) {
    await user.type(screen.getByLabelText("Bootstrap token"), token);
  }
}

beforeEach(() => {
  uninitialized();
});

afterEach(() => {
  clearToasts();
  Reflect.deleteProperty(navigator, "clipboard");
});

describe("SetupPage", () => {
  it("asks for name, email, password, Organization name and the required bootstrap token with guidance", async () => {
    renderAppAt("/");
    expect(
      await screen.findByRole("heading", { name: "Set up Scytale", level: 1 }),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("Name")).toBeInTheDocument();
    expect(screen.getByLabelText("Email")).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toBeInTheDocument();
    expect(screen.getByLabelText("Organization name")).toBeInTheDocument();
    expect(screen.getByLabelText("Bootstrap token")).toBeInTheDocument();
    expect(screen.getByText("SCYTALE_BOOTSTRAP_TOKEN", { selector: "code" })).toBeInTheDocument();
    expect(screen.getByText("scytale-server bootstrap", { selector: "code" })).toBeInTheDocument();
  });

  it("hides the bootstrap token when it is not required and sets up without one", async () => {
    uninitialized(false);
    let submitted: unknown;
    server.use(
      http.post(setupPath, async ({ request }) => {
        submitted = await request.json();
        return HttpResponse.json(currentUser());
      }),
    );
    const user = userEvent.setup();
    const { router } = renderAppAt("/");
    await screen.findByRole("heading", { name: "Set up Scytale", level: 1 });
    expect(screen.queryByLabelText("Bootstrap token")).not.toBeInTheDocument();

    await fillForm(user);
    await user.click(screen.getByRole("button", { name: "Set up Scytale" }));

    await waitFor(() => {
      expect(router.state.location.pathname).toBe(`/orgs/${DEFAULT_ORGANIZATION_ID}/projects`);
    });
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();
    expect(submitted).toEqual({
      name: "Ada Lovelace",
      email: "ada@example.com",
      password: "bootstrap password 1",
      organization_name: "Acme Corp",
    });
  });

  it("sets up with the bootstrap token and lands signed in on the empty Projects page", async () => {
    let submitted: unknown;
    const userBody = currentUser({ name: "Ada Lovelace", email: "ada@example.com" });
    server.use(
      http.post(setupPath, async ({ request }) => {
        submitted = await request.json();
        return HttpResponse.json(userBody);
      }),
    );
    const user = userEvent.setup();
    const { router } = renderAppAt("/");
    await screen.findByRole("heading", { name: "Set up Scytale", level: 1 });

    await fillForm(user, "the bootstrap token");
    await user.click(screen.getByRole("button", { name: "Set up Scytale" }));

    await waitFor(() => {
      expect(router.state.location.pathname).toBe(`/orgs/${DEFAULT_ORGANIZATION_ID}/projects`);
    });
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();
    expect(screen.getByText("No projects yet")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /User menu/i })).toBeInTheDocument();
    expect(submitted).toEqual({
      name: "Ada Lovelace",
      email: "ada@example.com",
      password: "bootstrap password 1",
      organization_name: "Acme Corp",
      bootstrap_token: "the bootstrap token",
    });

    // Setup is closed afterwards: the gate sends /setup to the home page.
    await router.navigate({ to: "/setup" });
    await waitFor(() => {
      expect(router.state.location.pathname).toBe(`/orgs/${DEFAULT_ORGANIZATION_ID}/projects`);
    });
    expect(
      screen.queryByRole("heading", { name: "Set up Scytale", level: 1 }),
    ).not.toBeInTheDocument();
  });

  it("shows client-side required and password rule messages without calling the API", async () => {
    let calls = 0;
    server.use(
      http.post(setupPath, () => {
        calls += 1;
        return HttpResponse.json(currentUser());
      }),
    );
    const user = userEvent.setup();
    renderAppAt("/");
    await screen.findByRole("heading", { name: "Set up Scytale", level: 1 });

    await user.type(screen.getByLabelText("Password"), "short");
    await user.type(screen.getByLabelText("Bootstrap token"), "token");
    await user.click(screen.getByRole("button", { name: "Set up Scytale" }));

    expect(await screen.findByText("Enter your name.")).toBeInTheDocument();
    expect(screen.getByText("Enter your email address.")).toBeInTheDocument();
    expect(screen.getByText("Password must be at least 12 characters.")).toBeInTheDocument();
    expect(screen.getByText("Enter an Organization name.")).toBeInTheDocument();
    expect(calls).toBe(0);

    await user.clear(screen.getByLabelText("Password"));
    await user.type(screen.getByLabelText("Password"), "bootstrap password 1");
    await user.clear(screen.getByLabelText("Bootstrap token"));
    await user.click(screen.getByRole("button", { name: "Set up Scytale" }));
    expect(await screen.findByText("Enter the bootstrap token.")).toBeInTheDocument();
    expect(calls).toBe(0);
  });

  it("shows server field errors on the matching fields and a toast with the request ID", async () => {
    server.use(
      http.post(setupPath, () =>
        HttpResponse.json(
          problem({
            status: 422,
            code: "validation_failed",
            title: "Unprocessable Entity",
            detail: "The request failed validation.",
            request_id: "req-setup-422",
            errors: [
              { location: "body.name", message: "name must be 1 to 64 characters" },
              { location: "body.email", message: "email must be a valid email address" },
              { location: "body.password", message: "password must be at least 12 characters" },
              {
                location: "body.organization_name",
                message: "organization name must be 1 to 64 characters",
              },
              { location: "body.bootstrap_token", message: "invalid bootstrap token field" },
            ],
          }),
          { status: 422 },
        ),
      ),
    );
    const user = userEvent.setup();
    renderAppAt("/");
    await screen.findByRole("heading", { name: "Set up Scytale", level: 1 });
    await fillForm(user, "the bootstrap token");
    await user.click(screen.getByRole("button", { name: "Set up Scytale" }));

    for (const [label, message] of [
      ["Name", "name must be 1 to 64 characters"],
      ["Email", "email must be a valid email address"],
      ["Password", "password must be at least 12 characters"],
      ["Organization name", "organization name must be 1 to 64 characters"],
      ["Bootstrap token", "invalid bootstrap token field"],
    ] as const) {
      const field = screen.getByLabelText(label);
      const error = await screen.findByText(message);
      expect(field.getAttribute("aria-describedby")).toContain(error.id);
      expect(field).toHaveAttribute("aria-invalid", "true");
    }
    const toast = await screen.findByRole("alert", { name: "Setup failed" });
    expect(toast).toHaveTextContent("req-setup-422");
    expect(screen.getByRole("button", { name: "Copy request ID" })).toBeInTheDocument();
  });

  it("shows a wrong token failure with a copyable request ID and stays on setup", async () => {
    server.use(
      http.post(setupPath, () =>
        HttpResponse.json(
          problem({
            status: 403,
            code: "forbidden",
            title: "Forbidden",
            detail: "The bootstrap token is not valid.",
            request_id: "req-setup-403",
          }),
          { status: 403 },
        ),
      ),
    );
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });
    const { router } = renderAppAt("/");
    await screen.findByRole("heading", { name: "Set up Scytale", level: 1 });
    await fillForm(user, "wrong token");
    await user.click(screen.getByRole("button", { name: "Set up Scytale" }));

    const toast = await screen.findByRole("alert", { name: "Setup failed" });
    expect(toast).toHaveTextContent("The bootstrap token is not valid.");
    expect(toast).toHaveTextContent("req-setup-403");
    expect(router.state.location.pathname).toBe("/setup");
    await user.click(screen.getByRole("button", { name: "Copy request ID" }));
    expect(writeText).toHaveBeenCalledWith("req-setup-403");
    expect(await screen.findByRole("button", { name: "Copied" })).toBeInTheDocument();
  });

  it("sends the losing submission to /login with a message when setup conflicts", async () => {
    let initialized = false;
    server.use(
      http.get("/api/v1/users/me", () => signedOutResponse()),
      http.get("/api/v1/instance/status", () =>
        HttpResponse.json(instanceStatus({ initialized, bootstrap_token_required: true })),
      ),
      http.post(setupPath, () => {
        initialized = true;
        return HttpResponse.json(
          problem({
            status: 409,
            code: "conflict",
            title: "Conflict",
            detail: "The Instance is already initialized.",
            request_id: "req-setup-409",
          }),
          { status: 409 },
        );
      }),
    );
    const user = userEvent.setup();
    const { router } = renderAppAt("/");
    await screen.findByRole("heading", { name: "Set up Scytale", level: 1 });
    await fillForm(user, "the bootstrap token");
    await user.click(screen.getByRole("button", { name: "Set up Scytale" }));

    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/login");
    });
    expect(await screen.findByRole("heading", { name: "Sign in", level: 1 })).toBeInTheDocument();
    const toast = await screen.findByRole("alert", { name: "Setup already completed" });
    expect(toast).toHaveTextContent("req-setup-409");
    expect(within(toast).getByRole("button", { name: "Copy request ID" })).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Set up Scytale", level: 1 }),
    ).not.toBeInTheDocument();
  });
});
