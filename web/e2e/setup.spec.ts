import type { Page } from "@playwright/test";
import type { LeakMarkers } from "../src/test/leak";
import { expect, test } from "./fixtures";
import { expectAccessible } from "./quality";

const allowedStorageKeys = ["scytale.theme", "scytale.sidebar", "scytale.lastOrganizationId"];

async function fillSetupForm(page: Page, markers: LeakMarkers, token: string) {
  await page.getByLabel("Name", { exact: true }).fill("Ada Lovelace");
  await page.getByLabel("Email").fill("ada@example.com");
  await page.getByLabel("Password").fill(markers.password);
  await page.getByLabel("Organization name").fill("Acme Corp");
  await page.getByLabel("Bootstrap token").fill(token);
}

test("sets up a fresh Instance with a token, arrives signed in, and closes setup afterwards", async ({
  api,
  leakCollector,
  markers,
  page,
  scytaleServer,
}) => {
  const response = await page.goto(`${scytaleServer.baseURL}/`);
  expect(response?.status()).toBe(200);
  await expect(page.getByRole("heading", { name: "Set up Scytale", level: 1 })).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/setup");
  await expect(page.getByText("SCYTALE_BOOTSTRAP_TOKEN", { exact: true })).toBeVisible();
  await expect(page.getByText("scytale-server bootstrap", { exact: true })).toBeVisible();
  await expectAccessible(page);

  // A wrong token is refused with the unauthenticated failure and keeps the form.
  await fillSetupForm(page, markers, `${markers.token}-wrong`);
  await page.getByRole("button", { name: "Set up Scytale" }).click();
  const refused = page.getByRole("alert", { name: "Setup failed" });
  await expect(refused).toContainText("The bootstrap token is not valid.");
  await expect(refused.getByRole("button", { name: "Copy request ID" })).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/setup");
  await expectAccessible(page);

  // The configured token claims the Instance and signs the first admin in.
  await page.getByLabel("Bootstrap token").fill(markers.token);
  await page.getByRole("button", { name: "Set up Scytale" }).click();
  await expect(page.getByRole("heading", { name: "Projects", level: 1 })).toBeVisible();
  await expect(page.getByText("No projects yet")).toBeVisible();
  await expect(page).toHaveURL(/\/orgs\/[0-9a-f-]+\/projects$/);
  await expect(page.getByRole("button", { name: /User menu/i })).toBeVisible();
  await expect(page.getByRole("button", { name: /Organization switcher/i })).toContainText(
    "Acme Corp",
  );

  const cookies = await page.context().cookies(scytaleServer.baseURL);
  const sessionCookie = cookies.find((cookie) => cookie.name === "__Host-scytale_session");
  expect(sessionCookie).toBeDefined();
  expect(sessionCookie?.httpOnly).toBe(true);
  expect(sessionCookie?.sameSite).toBe("Lax");
  expect(sessionCookie?.secure).toBe(true);
  expect(await page.evaluate(() => document.cookie)).not.toContain("scytale_session");
  const stored = await page.evaluate(() => ({
    local: Object.keys(window.localStorage),
    session: Object.keys(window.sessionStorage),
  }));
  expect(stored.session).toEqual([]);
  expect(stored.local.every((key) => allowedStorageKeys.includes(key))).toBe(true);

  // Setup is closed afterwards.
  await page.goto(`${scytaleServer.baseURL}/setup`);
  await expect(page.getByRole("heading", { name: "Projects", level: 1 })).toBeVisible();
  await expect(page).toHaveURL(/\/orgs\/[0-9a-f-]+\/projects$/);
  await expect(page.getByRole("heading", { name: "Set up Scytale", level: 1 })).toHaveCount(0);

  const status = await api.get("/api/v1/instance/status");
  expect(status.status).toBe(200);
  expect(JSON.parse(status.body)).toEqual({
    initialized: true,
    bootstrap_token_required: true,
  });

  const replay = await api.post("/api/v1/instance/setup", {
    headers: { "Content-Type": "application/json" },
    data: JSON.stringify({
      name: "Grace Hopper",
      email: "grace@example.com",
      password: markers.password,
      organization_name: "Other Corp",
      bootstrap_token: markers.token,
    }),
  });
  expect(replay.status).toBe(409);
  expect(JSON.parse(replay.body).code).toBe("conflict");

  await expect(
    scytaleServer.bootstrap({
      name: "Grace Hopper",
      email: "grace@example.com",
      organization: "Other Corp",
      password: markers.password,
    }),
  ).rejects.toThrow(/already initialized/i);

  leakCollector.record("page after setup URL", page.url());
  await expectAccessible(page);
});

test("two visitors submitting together leave the loser on the login page", async ({
  browser,
  leakCollector,
  markers,
  page,
  scytaleServer,
}) => {
  const setupURL = `${scytaleServer.baseURL}/`;
  await page.goto(setupURL);
  await expect(page.getByRole("heading", { name: "Set up Scytale", level: 1 })).toBeVisible();

  // The second visitor is a separate browser context with no shared cookies.
  const otherContext = await browser.newContext();
  const otherPage = await otherContext.newPage();
  await otherPage.goto(setupURL);
  await expect(otherPage.getByRole("heading", { name: "Set up Scytale", level: 1 })).toBeVisible();

  await fillSetupForm(page, markers, markers.token);
  await page.getByRole("button", { name: "Set up Scytale" }).click();
  await expect(page.getByRole("heading", { name: "Projects", level: 1 })).toBeVisible();

  // The second visitor already loaded /setup before the Instance was claimed.
  await fillSetupForm(otherPage, markers, markers.token);
  await otherPage.getByRole("button", { name: "Set up Scytale" }).click();
  await expect(otherPage.getByRole("heading", { name: "Sign in", level: 1 })).toBeVisible();
  expect(new URL(otherPage.url()).pathname).toBe("/login");
  const toast = otherPage.getByRole("alert", { name: "Setup already completed" });
  await expect(toast).toBeVisible();
  await expect(toast.getByRole("button", { name: "Copy request ID" })).toBeVisible();
  const otherCookies = await otherContext.cookies(scytaleServer.baseURL);
  expect(otherCookies.find((cookie) => cookie.name === "__Host-scytale_session")).toBeUndefined();
  await expectAccessible(otherPage);
  leakCollector.record("second visitor URL", otherPage.url());
  leakCollector.record("second visitor HTML", await otherPage.content());
  await otherContext.close();
});

test("sets up on a phone viewport with the keyboard", async ({ markers, page, scytaleServer }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`${scytaleServer.baseURL}/`);
  await expect(page.getByRole("heading", { name: "Set up Scytale", level: 1 })).toBeVisible();
  const noOverflow = () =>
    page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth);
  expect(await noOverflow()).toBe(true);
  await expectAccessible(page);

  await page.getByLabel("Name", { exact: true }).focus();
  await page.keyboard.insertText("Ada Lovelace");
  await page.keyboard.press("Tab");
  await page.keyboard.insertText("ada@example.com");
  await page.keyboard.press("Tab");
  await page.keyboard.insertText(markers.password);
  await page.keyboard.press("Tab");
  await page.keyboard.insertText("Acme Corp");
  await page.keyboard.press("Tab");
  await page.keyboard.insertText(markers.token);
  await page.keyboard.press("Tab");
  const submit = page.getByRole("button", { name: "Set up Scytale" });
  await expect(submit).toBeFocused();
  await page.keyboard.press("Enter");

  await expect(page.getByRole("heading", { name: "Projects", level: 1 })).toBeVisible();
  expect(await noOverflow()).toBe(true);
  await expectAccessible(page);
});
