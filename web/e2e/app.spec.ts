import { expect, findMarker, newMarkers, test } from "./fixtures";
import { expectPageHealthy, installQualityChecks } from "./quality";

test.beforeEach(async ({ page }) => {
  await installQualityChecks(page);
});

test("serves the SPA from the server origin and shows the Instance status", async ({
  page,
  scytaleServer,
}) => {
  const requests: string[] = [];
  page.on("request", (request) => requests.push(request.url()));
  const statusRequests: string[] = [];
  page.on("request", (request) => {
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
  expect(statusRequests.length).toBeGreaterThan(0);
  for (const url of requests) {
    expect(url.startsWith(scytaleServer.baseURL), `third-party request: ${url}`).toBe(true);
  }
  await expectPageHealthy(page);
});

test("index.html has no inline script and hashed assets are cached indefinitely", async ({
  request,
  scytaleServer,
}) => {
  const index = await request.get(`${scytaleServer.baseURL}/`);
  const html = await index.text();
  expect(html).not.toMatch(/<script(?![^>]*\bsrc=)/i);
  expect(html).toContain('type="module"');
  const scriptMatch = /src="(\/assets\/[^"]+\.js)"/.exec(html);
  expect(scriptMatch, "index.html references a bundled script").not.toBeNull();
  const scriptPath = scriptMatch?.[1] ?? "";

  const asset = await request.get(`${scytaleServer.baseURL}${scriptPath}`);
  expect(asset.status()).toBe(200);
  expect(asset.headers()["cache-control"]).toBe("public, max-age=31536000, immutable");
  expect(asset.headers()["content-type"]).toBe("text/javascript; charset=utf-8");
  expect(asset.headers()["x-content-type-options"]).toBe("nosniff");
});

test("switches between system, light and dark themes and remembers the choice", async ({
  page,
  scytaleServer,
}) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto(`${scytaleServer.baseURL}/`);

  const root = page.locator("html");
  const themeSelect = page.getByLabel("Theme");
  await expect(root).toHaveAttribute("data-theme", "dark");
  await expect(themeSelect).toHaveValue("system");

  // System changes are followed while the preference is system.
  await page.emulateMedia({ colorScheme: "light" });
  await expect(root).toHaveAttribute("data-theme", "light");

  await themeSelect.selectOption("dark");
  await expect(root).toHaveAttribute("data-theme", "dark");
  const stored = await page.evaluate(() => window.localStorage.getItem("scytale.theme"));
  expect(stored).toBe("dark");

  await page.reload();
  await expect(root).toHaveAttribute("data-theme", "dark");
  await expect(themeSelect).toHaveValue("dark");
  // A stored preference ignores the system scheme.
  await page.emulateMedia({ colorScheme: "light" });
  await expect(root).toHaveAttribute("data-theme", "dark");

  await themeSelect.selectOption("system");
  await expect(root).toHaveAttribute("data-theme", "light");
  await expectPageHealthy(page);
});

test("unknown URLs show the shared not-found message", async ({ page, scytaleServer }) => {
  const response = await page.goto(`${scytaleServer.baseURL}/orgs/missing/projects`);
  expect(response?.status()).toBe(200);
  await expect(
    page.getByRole("heading", { name: "Not found, or you don't have access" }),
  ).toBeVisible();
  await expectPageHealthy(page);
});

test("a failed page load shows an in-content panel with Retry", async ({ page, scytaleServer }) => {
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
  await expectPageHealthy(page);

  fail = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByText("This Instance is not set up yet.")).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "Could not load the Instance status" }),
  ).toHaveCount(0);
});

test("a failed chunk load offers Reload and never reloads by itself", async ({
  page,
  scytaleServer,
}) => {
  await page.route("**/assets/*.js", async (route) => {
    if (route.request().url().includes("instance-status-page")) {
      await route.abort();
      return;
    }
    await route.continue();
  });

  let documentRequests = 0;
  page.on("request", (request) => {
    if (request.resourceType() === "document") {
      documentRequests += 1;
    }
  });

  await page.goto(`${scytaleServer.baseURL}/`);
  await expect(
    page.getByRole("heading", { name: "A newer version of Scytale is available" }),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Reload" })).toBeVisible();

  const afterLoad = documentRequests;
  await page.waitForTimeout(1500);
  expect(documentRequests, "a failed chunk load must not reload by itself").toBe(afterLoad);

  await Promise.all([
    page.waitForRequest((request) => request.resourceType() === "document"),
    page.getByRole("button", { name: "Reload" }).click(),
  ]);
  await expect(
    page.getByRole("heading", { name: "A newer version of Scytale is available" }),
  ).toBeVisible();
  await expectPageHealthy(page);
});

test("leak markers never reach logs, error bodies, headers or URLs", async ({
  page,
  request,
  scytaleServer,
}) => {
  const markers = newMarkers();
  const before = scytaleServer.logs().length;
  const surfaces: string[] = [];

  const encodedQuery = encodeURIComponent(markers.token);
  const statusResp = await request.get(
    `${scytaleServer.baseURL}/api/v1/instance/status?token=${encodedQuery}`,
    {
      headers: {
        Authorization: `Bearer ${markers.key}`,
        Cookie: `scytale_session=${markers.password}`,
      },
    },
  );
  expect(statusResp.status()).toBe(422);
  surfaces.push(await statusResp.text());
  for (const [name, value] of Object.entries(statusResp.headers())) {
    surfaces.push(`${name}: ${value}`);
  }

  const unknownResp = await request.post(`${scytaleServer.baseURL}/api/v1/unknown`, {
    headers: { "Content-Type": "application/json" },
    data: JSON.stringify({ password: markers.password, token: markers.token, key: markers.key }),
  });
  expect(unknownResp.status()).toBe(404);
  surfaces.push(await unknownResp.text());
  for (const [name, value] of Object.entries(unknownResp.headers())) {
    surfaces.push(`${name}: ${value}`);
  }

  const indexResp = await request.get(
    `${scytaleServer.baseURL}/?token=${encodeURIComponent(markers.token)}`,
  );
  expect(indexResp.status()).toBe(200);
  surfaces.push(await indexResp.text());

  await page.goto(`${scytaleServer.baseURL}/`);
  await expect(page.getByRole("heading", { name: "Scytale", level: 1 })).toBeVisible();
  surfaces.push(page.url());

  const newLogs = scytaleServer.logs().slice(before);
  surfaces.push(newLogs);
  for (const surface of surfaces) {
    expect(findMarker(surface, markers), "planted marker leaked").toBeUndefined();
  }
  // The request that carried the marker really did reach the server.
  expect(newLogs).toContain("/api/v1/instance/status");
});
