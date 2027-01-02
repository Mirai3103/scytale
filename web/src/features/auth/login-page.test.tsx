import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { HttpResponse, http } from "msw";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { configureApiClient } from "@/api/client";
import { createQueryClient } from "@/app";
import { Toaster } from "@/components/toaster";
import { clearToasts } from "@/lib/toast";
import { createAppRouter } from "@/router";
import { currentUser, DEFAULT_ORGANIZATION_ID, problem } from "@/test/fixtures";
import { server, signedOutResponse } from "@/test/server";

configureApiClient();

beforeEach(() => {
  server.use(http.get("/api/v1/users/me", () => signedOutResponse()));
});

afterEach(() => {
  clearToasts();
  Reflect.deleteProperty(navigator, "clipboard");
});

function renderAt(path: string) {
  const history = createMemoryHistory({ initialEntries: [path] });
  const router = createAppRouter(history);
  const queryClient = createQueryClient();
  const view = render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
      <Toaster />
    </QueryClientProvider>,
  );
  return { router, queryClient, ...view };
}

function stubClipboard() {
  const writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText },
    configurable: true,
  });
  return writeText;
}

describe("LoginPage", () => {
  it("shows server field errors on the matching fields and a toast with the request ID", async () => {
    server.use(
      http.post("/api/v1/auth/login", () =>
        HttpResponse.json(
          problem({
            status: 422,
            code: "validation_failed",
            title: "Unprocessable Entity",
            detail: "The request failed validation.",
            request_id: "req-field-1",
            errors: [
              { location: "body.email", message: "expected length <= 254" },
              { location: "body.password", message: "expected length <= 128" },
            ],
          }),
          { status: 422 },
        ),
      ),
    );
    const user = userEvent.setup();
    renderAt("/login");

    const email = await screen.findByLabelText("Email");
    const password = screen.getByLabelText("Password");
    await user.type(email, "ada@example.com");
    await user.type(password, "bootstrap password 1");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    const emailError = await screen.findByText("expected length <= 254");
    expect(emailError.id).toBe(email.getAttribute("aria-describedby"));
    expect(email).toHaveAttribute("aria-invalid", "true");
    const passwordError = screen.getByText("expected length <= 128");
    expect(passwordError.id).toBe(password.getAttribute("aria-describedby"));
    expect(password).toHaveAttribute("aria-invalid", "true");

    const toast = await screen.findByRole("alert", { name: "Sign in failed" });
    expect(toast).toHaveTextContent("req-field-1");
    expect(screen.getByRole("button", { name: "Copy request ID" })).toBeInTheDocument();
  });

  it("keeps wrong credentials on the login form and leaves cached data alone", async () => {
    let submitted: unknown;
    server.use(
      http.post("/api/v1/auth/login", async ({ request }) => {
        submitted = await request.json();
        return HttpResponse.json(
          problem({
            status: 401,
            code: "invalid_credentials",
            title: "Unauthorized",
            detail: "Invalid email or password.",
            request_id: "req-bad-creds",
          }),
          { status: 401 },
        );
      }),
    );
    const user = userEvent.setup();
    const writeText = stubClipboard();
    const { router, queryClient } = renderAt("/login");
    queryClient.setQueryData(["unrelated-cache"], "kept");

    await user.type(await screen.findByLabelText("Email"), "  ADA@example.com  ");
    await user.type(screen.getByLabelText("Password"), "wrong password");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    const toast = await screen.findByRole("alert", { name: "Sign in failed" });
    expect(toast).toHaveTextContent("Invalid email or password.");
    expect(toast).toHaveTextContent("req-bad-creds");
    expect(router.state.location.pathname).toBe("/login");
    expect(queryClient.getQueryData(["unrelated-cache"])).toBe("kept");
    expect(submitted).toEqual({ email: "  ADA@example.com  ", password: "wrong password" });

    await user.click(screen.getByRole("button", { name: "Copy request ID" }));
    expect(writeText).toHaveBeenCalledWith("req-bad-creds");
    expect(await screen.findByRole("button", { name: "Copied" })).toBeInTheDocument();
  });

  it("signs in and returns to the requested deep link", async () => {
    let submitted: unknown;
    server.use(
      http.post("/api/v1/auth/login", async ({ request }) => {
        submitted = await request.json();
        return HttpResponse.json(currentUser());
      }),
    );
    const user = userEvent.setup();
    const { router } = renderAt("/login?redirect=%2Forgs%2Fabc%2Fprojects");

    await user.type(await screen.findByLabelText("Email"), "  ADA@example.com  ");
    await user.type(screen.getByLabelText("Password"), "bootstrap password 1");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/orgs/abc/projects");
    });
    expect(submitted).toEqual({
      email: "  ADA@example.com  ",
      password: "bootstrap password 1",
    });
    // replace, not push: Back must not return to /login.
    expect(router.history.length).toBe(1);
    expect(
      await screen.findByRole("heading", { name: "Not found, or you don't have access" }),
    ).toBeInTheDocument();
  });

  it("refuses an external return address and lands on /", async () => {
    server.use(http.post("/api/v1/auth/login", () => HttpResponse.json(currentUser())));
    const user = userEvent.setup();
    const { router } = renderAt("/login?redirect=https%3A%2F%2Fevil.example%2Fsteal");

    await user.type(await screen.findByLabelText("Email"), "ada@example.com");
    await user.type(screen.getByLabelText("Password"), "bootstrap password 1");
    await user.click(screen.getByRole("button", { name: "Sign in" }));

    await waitFor(() => {
      expect(router.state.location.pathname).toBe(`/orgs/${DEFAULT_ORGANIZATION_ID}/projects`);
    });
    expect(await screen.findByRole("heading", { name: "Projects", level: 1 })).toBeInTheDocument();
  });

  it("replaces repeated failure toasts and clears them after signing in", async () => {
    let attempts = 0;
    server.use(
      http.post("/api/v1/auth/login", () => {
        attempts += 1;
        if (attempts === 1) {
          return HttpResponse.json(
            problem({
              status: 401,
              code: "invalid_credentials",
              title: "Unauthorized",
              detail: "Invalid email or password.",
              request_id: "req-first-failure",
            }),
            { status: 401 },
          );
        }
        if (attempts === 2) {
          return HttpResponse.json(
            problem({
              status: 401,
              code: "invalid_credentials",
              title: "Unauthorized",
              detail: "Invalid email or password.",
              request_id: "req-second-failure",
            }),
            { status: 401 },
          );
        }
        return HttpResponse.json(currentUser());
      }),
    );
    const user = userEvent.setup();
    const { router } = renderAt("/login");
    await user.type(await screen.findByLabelText("Email"), "ada@example.com");
    await user.type(screen.getByLabelText("Password"), "bootstrap password 1");
    const signIn = screen.getByRole("button", { name: "Sign in" });

    await user.click(signIn);
    expect(await screen.findByRole("alert", { name: "Sign in failed" })).toHaveTextContent(
      "req-first-failure",
    );

    await user.click(signIn);
    await waitFor(() => {
      const alerts = screen.getAllByRole("alert", { name: "Sign in failed" });
      expect(alerts).toHaveLength(1);
      expect(alerts[0]).toHaveTextContent("req-second-failure");
      expect(alerts[0]).not.toHaveTextContent("req-first-failure");
    });

    await user.click(signIn);
    await waitFor(() => {
      expect(router.state.location.pathname).toBe(`/orgs/${DEFAULT_ORGANIZATION_ID}/projects`);
    });
    expect(screen.queryByRole("alert", { name: "Sign in failed" })).not.toBeInTheDocument();
  });

  it("shows client-side required messages without calling the API", async () => {
    let calls = 0;
    server.use(
      http.post("/api/v1/auth/login", () => {
        calls += 1;
        return HttpResponse.json(currentUser());
      }),
    );
    const user = userEvent.setup();
    renderAt("/login");
    await user.click(await screen.findByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Enter your email address.")).toBeInTheDocument();
    expect(screen.getByText("Enter your password.")).toBeInTheDocument();
    expect(calls).toBe(0);
  });
});
