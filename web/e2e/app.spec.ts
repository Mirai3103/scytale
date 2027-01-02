import { expect, signIn, test } from "./fixtures";
import { expectAccessible } from "./quality";

const immutableCache = "public, max-age=31536000, immutable";
const deepLink = "/orgs/0192f3a4-5b6c-7d8e-9f00-112233445566/projects";

test("serves the SPA from the server origin and shows the Instance status after signing in", async ({
  page,
  scytaleServer,
  user,
}) => {
  const thirdParty: string[] = [];
  const statusRequests: string[] = [];
  page.on("request", (request) => {
    if (!request.url().startsWith(scytaleServer.baseURL)) {
      thirdParty.push(request.url());
    }
    if (request.url().endsWith("/api/v1/instance/status")) {
      statusRequests.push(request.url());
    }
  });

  const response = await page.goto(`${scytaleServer.baseURL}/login`);
  expect(response?.status()).toBe(200);
  expect(response?.headers()["content-type"]).toBe("text/html; charset=utf-8");
  expect(response?.headers()["cache-control"]).toBe("no-cache");
  expect(response?.headers()["referrer-policy"]).toBe("no-referrer");
  expect(response?.headers()["x-content-type-options"]).toBe("nosniff");
  const csp = response?.headers()["content-security-policy"] ?? "";
  expect(csp).toContain("default-src 'self'");
  expect(csp).toContain("script-src 'self'");
  expect(csp).not.toContain("unsafe-eval");

  await signIn(page, scytaleServer.baseURL, user);
  await expect(page.getByRole("heading", { name: "Scytale", level: 1 })).toBeVisible();
  await expect(page.getByText("This Instance is set up and ready to use.")).toBeVisible();
  await expect(page.getByText("Initialized").locator("..")).toContainText("Yes");
  await expect(page.getByText("Bootstrap token required for setup").locator("..")).toContainText(
    "Yes",
  );
  // The page read the status through the generated client on the same origin.
  expect(statusRequests.length).toBeGreaterThanOrEqual(1);
  expect(thirdParty).toEqual([]);
  await expectAccessible(page);
});

test("index.html has no inline script and hashed assets are cached indefinitely", async ({
  api,
  page,
  scytaleServer,
}) => {
  await page.goto(`${scytaleServer.baseURL}/login`);
  await expect(page.getByRole("heading", { name: "Sign in", level: 1 })).toBeVisible();

  const index = await api.get("/");
  expect(index.status).toBe(200);
  expect(index.body).not.toMatch(/<script(?![^>]*\bsrc=)/i);
  expect(index.body).toContain('type="module"');
  const scriptMatch = /src="(\/assets\/[^"]+\.js)"/.exec(index.body);
  expect(scriptMatch, "index.html references a bundled script").not.toBeNull();
  const scriptPath = scriptMatch?.[1] ?? "";

  const asset = await api.get(scriptPath);
  expect(asset.status).toBe(200);
  expect(asset.headers["cache-control"]).toBe(immutableCache);
  expect(asset.headers["content-type"]).toBe("text/javascript; charset=utf-8");
  expect(asset.headers["x-content-type-options"]).toBe("nosniff");
});

test("switches between system, light and dark themes and remembers the choice", async ({
  page,
  scytaleServer,
}) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto(`${scytaleServer.baseURL}/login`);

  const root = page.locator("html");
  const themeGroup = page.getByRole("group", { name: "Theme" });
  const systemButton = themeGroup.getByRole("button", { name: "System" });
  const darkButton = themeGroup.getByRole("button", { name: "Dark" });
  const lightButton = themeGroup.getByRole("button", { name: "Light" });

  await expect(page.getByRole("heading", { name: "Sign in", level: 1 })).toBeVisible();
  await expect(root).toHaveClass(/\bdark\b/);
  await expect(systemButton).toHaveAttribute("aria-pressed", "true");

  // System changes are followed while the preference is system.
  await page.emulateMedia({ colorScheme: "light" });
  await expect(root).not.toHaveClass(/\bdark\b/);
  await expectAccessible(page);

  await darkButton.click();
  await expect(root).toHaveClass(/\bdark\b/);
  await expect(darkButton).toHaveAttribute("aria-pressed", "true");
  await expectAccessible(page);
  const stored = await page.evaluate(() => window.localStorage.getItem("scytale.theme"));
  expect(stored).toBe("dark");

  await page.reload();
  await expect(root).toHaveClass(/\bdark\b/);
  await expect(darkButton).toHaveAttribute("aria-pressed", "true");
  // A stored preference ignores the system scheme.
  await page.emulateMedia({ colorScheme: "light" });
  await expect(root).toHaveClass(/\bdark\b/);

  await lightButton.click();
  await expect(root).not.toHaveClass(/\bdark\b/);
  await expect(lightButton).toHaveAttribute("aria-pressed", "true");

  await systemButton.click();
  await expect(root).not.toHaveClass(/\bdark\b/);
  await expectAccessible(page);
});

test("signs in from a deep link, returns to it, and signs out", async ({
  page,
  scytaleServer,
  user,
}) => {
  await page.goto(`${scytaleServer.baseURL}${deepLink}`);
  await expect(page.getByRole("heading", { name: "Sign in", level: 1 })).toBeVisible();
  const loginURL = new URL(page.url());
  expect(loginURL.pathname).toBe("/login");
  expect(loginURL.searchParams.get("redirect")).toBe(deepLink);

  // Email is matched regardless of case and surrounding spaces.
  await page.getByLabel("Email").fill("  ADA@example.com  ");
  await page.getByLabel("Password").fill(user.password);
  await page.getByRole("button", { name: "Sign in" }).click();

  await expect(page).toHaveURL(`${scytaleServer.baseURL}${deepLink}`);
  await expect(
    page.getByRole("heading", { name: "Not found, or you don't have access" }),
  ).toBeVisible();
  const cookies = await page.context().cookies(scytaleServer.baseURL);
  const sessionCookie = cookies.find((cookie) => cookie.name === "__Host-scytale_session");
  expect(sessionCookie).toBeDefined();
  expect(sessionCookie?.httpOnly).toBe(true);
  expect(sessionCookie?.sameSite).toBe("Lax");
  expect(sessionCookie?.secure).toBe(true);
  // The token is unreachable from page scripts and never stored by the app.
  expect(await page.evaluate(() => document.cookie)).not.toContain("scytale_session");
  const stored = await page.evaluate(() => ({
    local: Object.keys(window.localStorage),
    session: Object.keys(window.sessionStorage),
  }));
  expect(stored.session).toEqual([]);
  expect(
    stored.local.every(
      (key) =>
        key === "scytale.theme" ||
        key === "scytale.sidebar" ||
        key === "scytale.lastOrganizationId",
    ),
  ).toBe(true);
  await expectAccessible(page);

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in", level: 1 })).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/login");

  // The session ended on the server: the deep link now requires sign-in again.
  await page.goto(`${scytaleServer.baseURL}${deepLink}`);
  await expect(page.getByRole("heading", { name: "Sign in", level: 1 })).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/login");
});

test("wrong credentials stay on the login form and server field errors land on the field", async ({
  page,
  scytaleServer,
  user,
}) => {
  await page.goto(`${scytaleServer.baseURL}/login`);

  // A server validation error maps onto the matching field.
  await page.getByLabel("Email").fill(`${"a".repeat(300)}@example.com`);
  await page.getByLabel("Password").fill("some long enough password");
  await page.getByRole("button", { name: "Sign in" }).click();
  const email = page.getByLabel("Email");
  await expect(email).toHaveAttribute("aria-invalid", "true");
  const describedBy = await email.getAttribute("aria-describedby");
  expect(describedBy).toBeTruthy();
  await expect(page.locator(`[id="${describedBy}"]`)).toContainText("expected length <= 254");
  const validationToast = page.getByRole("alert", { name: "Sign in failed" }).last();
  await expect(validationToast).toBeVisible();
  await expect(validationToast.getByRole("button", { name: "Copy request ID" })).toBeVisible();

  // Wrong password and unknown email get the same uniform error and no redirect.
  await email.fill("ada@example.com");
  await page.getByLabel("Password").fill(`${user.password}-wrong`);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(validationToast).toContainText("Invalid email or password.");
  await expect(validationToast.getByRole("button", { name: "Copy request ID" })).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/login");

  await email.fill("nobody@example.com");
  await page.getByLabel("Password").fill(user.password);
  const unknownLogin = page.waitForResponse(
    (response) =>
      response.url().endsWith("/api/v1/auth/login") && response.request().method() === "POST",
  );
  await page.getByRole("button", { name: "Sign in" }).click();
  await unknownLogin;
  await expect(page.getByRole("alert", { name: "Sign in failed" }).last()).toContainText(
    "Invalid email or password.",
  );
  // Wait for the form to leave its submitting state before measuring contrast;
  // the previous error toast already has the same text.
  await expect(page.getByRole("button", { name: "Sign in" })).toBeEnabled();
  expect(new URL(page.url()).pathname).toBe("/login");
  await expect(page.getByRole("button", { name: "Sign out" })).toHaveCount(0);
  await expectAccessible(page);
});

test("refuses an external return address after signing in", async ({
  page,
  scytaleServer,
  user,
}) => {
  await page.goto(
    `${scytaleServer.baseURL}/login?redirect=${encodeURIComponent("https://evil.example/steal")}`,
  );
  await page.getByLabel("Email").fill(user.email);
  await page.getByLabel("Password").fill(user.password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
  const landed = new URL(page.url());
  expect(landed.origin).toBe(scytaleServer.baseURL);
  expect(landed.pathname).toBe("/");
});

test("signing out in one tab signs out another tab", async ({
  context,
  page,
  scytaleServer,
  user,
}) => {
  await signIn(page, scytaleServer.baseURL, user);
  await expect(page.getByRole("heading", { name: "Scytale", level: 1 })).toBeVisible();

  const other = await context.newPage();
  await other.goto(`${scytaleServer.baseURL}/`);
  await expect(other.getByRole("button", { name: "Sign out" })).toBeVisible();

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in", level: 1 })).toBeVisible();
  await expect(other.getByRole("heading", { name: "Sign in", level: 1 })).toBeVisible();
  expect(new URL(other.url()).pathname).toBe("/login");
  await other.close();
});

test("unknown URLs show the shared not-found message when signed in", async ({
  page,
  scytaleServer,
  user,
}) => {
  await signIn(page, scytaleServer.baseURL, user);
  const response = await page.goto(`${scytaleServer.baseURL}/orgs/missing/projects`);
  expect(response?.status()).toBe(200);
  await expect(
    page.getByRole("heading", { name: "Not found, or you don't have access" }),
  ).toBeVisible();
  await expectAccessible(page);
});

test("a failed page load shows an in-content panel with Retry and keeps the layout", async ({
  page,
  scytaleServer,
  user,
}) => {
  let fail = true;
  await page.route("**/api/v1/instance/status", async (route) => {
    if (fail) {
      await route.fulfill({
        status: 500,
        contentType: "application/problem+json",
        body: JSON.stringify({
          type: "about:blank",
          title: "Internal Server Error",
          status: 500,
          detail: "An internal error occurred.",
          code: "internal_error",
          request_id: "e2e-request-1",
          errors: [],
        }),
      });
      return;
    }
    await route.continue();
  });

  await signIn(page, scytaleServer.baseURL, user);
  await expect(
    page.getByRole("heading", { name: "Could not load the Instance status" }),
  ).toBeVisible();
  await expect(page.getByText("e2e-request-1")).toBeVisible();
  // The error panel lives inside the signed-in shell: header and theme control stay.
  await expect(page.getByRole("heading", { name: "Scytale", level: 1 })).toHaveCount(0);
  await expect(page.getByRole("banner")).toBeVisible();
  await expect(page.getByRole("group", { name: "Theme" })).toBeVisible();
  await expectAccessible(page);

  fail = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByText("This Instance is set up and ready to use.")).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Could not load the Instance status" }),
  ).toHaveCount(0);
  await expectAccessible(page);
});

test("a failed chunk load offers Reload and never reloads by itself", async ({
  page,
  scytaleServer,
  user,
}) => {
  let documentRequests = 0;
  page.on("request", (request) => {
    if (request.resourceType() === "document") {
      documentRequests += 1;
    }
  });

  // Fail the lazily loaded page chunk once; a self-reload would then silently
  // succeed, which is exactly what must not happen.
  let chunkAttempts = 0;
  await page.route("**/assets/*.js", async (route) => {
    if (!route.request().url().includes("instance-status-page")) {
      await route.continue();
      return;
    }
    chunkAttempts += 1;
    if (chunkAttempts === 1) {
      await route.abort();
      return;
    }
    await route.continue();
  });

  await page.goto(`${scytaleServer.baseURL}/login`);
  await page.getByLabel("Email").fill(user.email);
  await page.getByLabel("Password").fill(user.password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(
    page.getByRole("heading", { name: "A newer version of Scytale is available" }),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Reload" })).toBeVisible();
  expect(chunkAttempts).toBe(1);
  // The signed-in header stays visible inside the layout.
  await expect(page.getByRole("banner")).toBeVisible();
  await expect(page.getByRole("group", { name: "Theme" })).toBeVisible();
  await expectAccessible(page);

  // Exactly one document request from goto until the click: no self-reload.
  expect(documentRequests).toBe(1);
  await page.waitForTimeout(1500);
  expect(documentRequests, "a failed chunk load must not reload by itself").toBe(1);
  expect(chunkAttempts).toBe(1);

  await Promise.all([
    page.waitForRequest((request) => request.resourceType() === "document"),
    page.getByRole("button", { name: "Reload" }).click(),
  ]);
  await expect(page.getByText("This Instance is set up and ready to use.")).toBeVisible();
  expect(documentRequests).toBe(2);
  expect(chunkAttempts).toBe(2);
});

test("leak markers never reach logs, error bodies, headers or the page", async ({
  page,
  api,
  markers,
  scytaleServer,
}) => {
  const encodedToken = encodeURIComponent(markers.token);
  const status = await api.get(`/api/v1/instance/status?token=${encodedToken}`, {
    headers: { "X-Scytale-Extra": markers.key },
  });
  expect(status.status).toBe(422);

  const unknown = await api.post("/api/v1/unknown", {
    headers: { "Content-Type": "application/json" },
    data: JSON.stringify({ password: markers.password, token: markers.token, key: markers.key }),
  });
  expect(unknown.status).toBe(404);

  const index = await api.get(`/?token=${encodedToken}`);
  expect(index.status).toBe(200);

  await page.goto(`${scytaleServer.baseURL}/login`);
  await expect(page.getByRole("heading", { name: "Sign in", level: 1 })).toBeVisible();
  await expectAccessible(page);

  // The requests carried the markers and reached the server.
  const logs = scytaleServer.logs();
  expect(logs).toContain("/api/v1/instance/status");
  expect(logs).toContain('"status":404');
  expect(logs).toContain('"status":422');
});
