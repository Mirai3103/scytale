import { expect, test } from "./fixtures";
import { expectAccessible } from "./quality";

const immutableCache = "public, max-age=31536000, immutable";

test("serves the SPA from the server origin and shows the Instance status", async ({
  page,
  scytaleServer,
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

  const response = await page.goto(`${scytaleServer.baseURL}/`);
  expect(response?.status()).toBe(200);
  expect(response?.headers()["content-type"]).toBe("text/html; charset=utf-8");
  expect(response?.headers()["cache-control"]).toBe("no-cache");
  expect(response?.headers()["referrer-policy"]).toBe("no-referrer");
  expect(response?.headers()["x-content-type-options"]).toBe("nosniff");
  const csp = response?.headers()["content-security-policy"] ?? "";
  expect(csp).toContain("default-src 'self'");
  expect(csp).toContain("script-src 'self'");
  expect(csp).not.toContain("unsafe-eval");

  await expect(page.getByRole("heading", { name: "Scytale", level: 1 })).toBeVisible();
  await expect(page.getByText("This Instance is not set up yet.")).toBeVisible();
  await expect(page.getByText("Initialized").locator("..")).toContainText("No");
  await expect(page.getByText("Bootstrap token required for setup").locator("..")).toContainText(
    "Yes",
  );
  // The page read the status through the generated client on the same origin.
  expect(statusRequests).toHaveLength(1);
  expect(thirdParty).toEqual([]);
  await expectAccessible(page);
});

test("index.html has no inline script and hashed assets are cached indefinitely", async ({
  api,
  page,
  scytaleServer,
}) => {
  await page.goto(`${scytaleServer.baseURL}/`);
  await expect(page.getByRole("heading", { name: "Scytale", level: 1 })).toBeVisible();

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
  await page.goto(`${scytaleServer.baseURL}/`);

  const root = page.locator("html");
  const themeGroup = page.getByRole("group", { name: "Theme" });
  const systemButton = themeGroup.getByRole("button", { name: "System" });
  const darkButton = themeGroup.getByRole("button", { name: "Dark" });
  const lightButton = themeGroup.getByRole("button", { name: "Light" });

  await expect(page.getByRole("heading", { name: "Scytale", level: 1 })).toBeVisible();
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

test("unknown URLs show the shared not-found message", async ({ page, scytaleServer }) => {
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

  await page.goto(`${scytaleServer.baseURL}/`);
  await expect(
    page.getByRole("heading", { name: "Could not load the Instance status" }),
  ).toBeVisible();
  await expect(page.getByText("e2e-request-1")).toBeVisible();
  // The error panel lives inside the layout: header and theme control stay.
  await expect(page.getByRole("heading", { name: "Scytale", level: 1 })).toHaveCount(0);
  await expect(page.getByRole("banner")).toBeVisible();
  await expect(page.getByRole("group", { name: "Theme" })).toBeVisible();
  await expectAccessible(page);

  fail = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByText("This Instance is not set up yet.")).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Could not load the Instance status" }),
  ).toHaveCount(0);
  await expectAccessible(page);
});

test("a failed chunk load offers Reload and never reloads by itself", async ({
  page,
  scytaleServer,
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

  await page.goto(`${scytaleServer.baseURL}/`);
  await expect(
    page.getByRole("heading", { name: "A newer version of Scytale is available" }),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Reload" })).toBeVisible();
  expect(chunkAttempts).toBe(1);
  // The header stays visible inside the layout.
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
  await expect(page.getByText("This Instance is not set up yet.")).toBeVisible();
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

  await page.goto(`${scytaleServer.baseURL}/`);
  await expect(page.getByRole("heading", { name: "Scytale", level: 1 })).toBeVisible();
  await expectAccessible(page);

  // The requests carried the markers and reached the server.
  const logs = scytaleServer.logs();
  expect(logs).toContain("/api/v1/instance/status");
  expect(logs).toContain('"status":404');
  expect(logs).toContain('"status":422');
});
