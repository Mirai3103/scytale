import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { test as base, expect, type Page } from "@playwright/test";
import { Client } from "pg";
import { findMarker, type LeakMarkers, newLeakMarkers } from "../src/test/leak";
import { expectAccessible } from "./quality";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const binaryBase = path.join(repoRoot, "bin", "scytale-server");

// `task build` writes bin/scytale-server. Windows needs the .exe name to spawn
// it, so mirror the freshly built binary when it is newer than the .exe copy.
function resolveBinary(): string | undefined {
  if (process.platform !== "win32") {
    return fs.existsSync(binaryBase) ? binaryBase : undefined;
  }
  const executable = `${binaryBase}.exe`;
  const baseExists = fs.existsSync(binaryBase);
  const exeExists = fs.existsSync(executable);
  if (
    baseExists &&
    (!exeExists || fs.statSync(binaryBase).mtimeMs > fs.statSync(executable).mtimeMs)
  ) {
    fs.copyFileSync(binaryBase, executable);
  }
  return fs.existsSync(executable) ? executable : undefined;
}

export type TestOrganization = {
  id: string;
  slug: string;
  name: string;
};

export type ScytaleServer = {
  baseURL: string;
  /** All server log lines emitted so far, in order. */
  logs: () => string;
  /** Every Audit Event row across partitions as JSON text, for leak scanning. */
  auditRows: () => Promise<string[]>;
  /** Run scytale-server bootstrap against this test's database. */
  bootstrap: (input: BootstrapInput) => Promise<void>;
  /**
   * Test setup only: create an Organization through SQL, since no product
   * surface can create Organizations yet. When userEmail is given, also add
   * that User as Organization admin; without it the Organization has no
   * Membership and stays foreign to every signed-in User.
   */
  createOrganization: (input: {
    userEmail?: string;
    name: string;
    slug: string;
  }) => Promise<TestOrganization>;
  /** Test setup only: remove every Organization Membership of a User. */
  removeMemberships: (email: string) => Promise<void>;
  stop: () => Promise<void>;
};

export type BootstrapInput = {
  name: string;
  email: string;
  organization: string;
  password: string;
};

export type TestUser = {
  name: string;
  email: string;
  password: string;
};

async function runBootstrap(
  binary: string,
  databaseURL: string,
  input: BootstrapInput,
): Promise<void> {
  const child = spawn(
    binary,
    [
      "bootstrap",
      "--name",
      input.name,
      "--email",
      input.email,
      "--organization",
      input.organization,
    ],
    {
      cwd: repoRoot,
      env: {
        ...process.env,
        SCYTALE_DATABASE_URL: databaseURL,
        SCYTALE_BOOTSTRAP_PASSWORD: input.password,
        SCYTALE_LOG_LEVEL: "info",
      },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  let output = "";
  child.stdout.on("data", (chunk: Buffer) => {
    output += chunk.toString("utf8");
  });
  child.stderr.on("data", (chunk: Buffer) => {
    output += chunk.toString("utf8");
  });
  const exit = Promise.withResolvers<number | null>();
  child.once("exit", (exitCode) => exit.resolve(exitCode));
  child.once("error", (error) => exit.reject(error));
  const code = await exit.promise;
  if (code !== 0) {
    throw new Error(`scytale-server bootstrap failed (code=${code}): ${output}`);
  }
}

/** Sign in through the login form and wait for the signed-in shell. */
export async function signIn(
  page: Page,
  baseURL: string,
  user: TestUser,
  credentials?: { email?: string; password?: string },
): Promise<void> {
  await page.goto(`${baseURL}/login`);
  await page.getByLabel("Email").fill(credentials?.email ?? user.email);
  await page.getByLabel("Password").fill(credentials?.password ?? user.password);
  await page.getByRole("button", { name: "Sign in" }).click();
  // On phones the sidebar lives behind the navigation trigger until opened.
  await expect(
    page
      .getByRole("button", { name: /User menu/i })
      .or(page.getByRole("button", { name: "Open navigation" })),
  ).toBeVisible();
}

/** Open the User menu and wait for its contents. */
export async function openUserMenu(page: Page): Promise<void> {
  await page.getByRole("button", { name: /User menu/i }).click();
  await expect(page.getByRole("button", { name: "Sign out" })).toBeVisible();
}

/** Sign out through the User menu and wait for the login page. */
export async function signOut(page: Page): Promise<void> {
  await openUserMenu(page);
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in", level: 1 })).toBeVisible();
}

type LogEntry = { msg?: string; address?: string };

type LeakSurface = { name: string; text: string };
type LeakCollector = {
  surfaces: LeakSurface[];
  record: (name: string, text: string) => void;
};

export type ApiResponse = {
  status: number;
  headers: Record<string, string>;
  body: string;
};

export type ApiClient = {
  get: (path: string, init?: ApiRequestInit) => Promise<ApiResponse>;
  post: (path: string, init?: ApiRequestInit) => Promise<ApiResponse>;
};

type ApiRequestInit = {
  headers?: Record<string, string>;
  data?: string;
};

function markerHeaders(markers: LeakMarkers): Record<string, string> {
  return {
    Authorization: `Bearer ${markers.token}`,
    "X-Scytale-Key": markers.key,
    "X-Scytale-Password": markers.password,
  };
}

async function createDatabase(adminURL: string): Promise<{ url: string; name: string }> {
  const name = `scytale_e2e_${crypto.randomUUID().replaceAll("-", "").slice(0, 16)}`;
  const admin = new Client({ connectionString: adminURL });
  await admin.connect();
  try {
    await admin.query(`CREATE DATABASE "${name}"`);
  } finally {
    await admin.end();
  }
  const url = new URL(adminURL);
  url.pathname = `/${name}`;
  return { url: url.toString(), name };
}

async function dropDatabase(adminURL: string, name: string): Promise<void> {
  const admin = new Client({ connectionString: adminURL });
  await admin.connect();
  try {
    await admin.query(
      "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
      [name],
    );
    await admin.query(`DROP DATABASE IF EXISTS "${name}"`);
  } finally {
    await admin.end();
  }
}

async function startServer(databaseURL: string): Promise<ScytaleServer> {
  const binary = resolveBinary();
  if (!binary) {
    throw new Error("server binary not found in bin/; run task e2e to build it first");
  }

  const lines: string[] = [];
  const child = spawn(binary, [], {
    cwd: repoRoot,
    env: {
      ...process.env,
      SCYTALE_DATABASE_URL: databaseURL,
      SCYTALE_ROOT_KEY: crypto.randomBytes(32).toString("base64"),
      SCYTALE_PUBLIC_URL: "https://scytale.example.com",
      SCYTALE_LISTEN_ADDR: "127.0.0.1:0",
      SCYTALE_LOG_LEVEL: "info",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });

  const ready = Promise.withResolvers<string>();
  let address = "";
  let pending = "";
  const handleLine = (line: string) => {
    lines.push(line);
    if (!line.trim()) {
      return;
    }
    let entry: LogEntry;
    try {
      entry = JSON.parse(line) as LogEntry;
    } catch {
      return;
    }
    if (entry.msg === "server starting" && entry.address) {
      address = entry.address;
    }
    if (entry.msg === "server ready" && address) {
      ready.resolve(address);
    }
  };
  const onData = (chunk: Buffer) => {
    pending += chunk.toString("utf8");
    const parts = pending.split(/\r?\n/);
    pending = parts.pop() ?? "";
    for (const part of parts) {
      handleLine(part);
    }
  };
  child.stderr.on("data", onData);
  child.stdout.on("data", onData);
  child.once("exit", (code, signal) => {
    ready.reject(
      new Error(
        `scytale-server exited before becoming ready (code=${code}, signal=${signal}): ${lines.join("\n")}`,
      ),
    );
  });
  child.once("error", ready.reject);

  const listenAddress = await ready.promise;
  return {
    baseURL: `http://${listenAddress}`,
    logs: () => lines.join("\n"),
    auditRows: async () => {
      const client = new Client({ connectionString: databaseURL });
      await client.connect();
      try {
        const result = await client.query(
          "SELECT row_to_json(a)::text AS row FROM audit_log a ORDER BY a.occurred_at, a.id",
        );
        return result.rows.map((entry: { row: string }) => entry.row);
      } finally {
        await client.end();
      }
    },
    bootstrap: (input) => runBootstrap(binary, databaseURL, input),
    createOrganization: async (input) => {
      const client = new Client({ connectionString: databaseURL });
      await client.connect();
      try {
        await client.query("BEGIN");
        const organizationId = crypto.randomUUID();
        await client.query("INSERT INTO organizations (id, slug, name) VALUES ($1, $2, $3)", [
          organizationId,
          input.slug,
          input.name,
        ]);
        for (const [slug, name] of [
          ["admin", "Admin"],
          ["member", "Member"],
          ["no-access", "No access"],
        ] as const) {
          await client.query(
            "INSERT INTO organization_roles (id, organization_id, slug, name, built_in) VALUES ($1, $2, $3, $4, true)",
            [crypto.randomUUID(), organizationId, slug, name],
          );
        }
        if (input.userEmail !== undefined) {
          const user = await client.query("SELECT id FROM users WHERE email = $1", [
            input.userEmail.trim().toLowerCase(),
          ]);
          const userId = user.rows[0]?.id;
          if (typeof userId !== "string") {
            throw new Error(`no User with email ${input.userEmail}`);
          }
          const membershipId = crypto.randomUUID();
          await client.query(
            "INSERT INTO organization_memberships (id, organization_id, user_id) VALUES ($1, $2, $3)",
            [membershipId, organizationId, userId],
          );
          const role = await client.query(
            "SELECT id FROM organization_roles WHERE organization_id = $1 AND slug = 'admin'",
            [organizationId],
          );
          const roleId = role.rows[0]?.id;
          if (typeof roleId !== "string") {
            throw new Error("built-in admin Role was not created");
          }
          await client.query(
            "INSERT INTO organization_membership_roles (organization_id, membership_id, role_id) VALUES ($1, $2, $3)",
            [organizationId, membershipId, roleId],
          );
        }
        await client.query("COMMIT");
        return { id: organizationId, slug: input.slug, name: input.name };
      } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
      } finally {
        await client.end();
      }
    },
    removeMemberships: async (email) => {
      const client = new Client({ connectionString: databaseURL });
      await client.connect();
      try {
        await client.query(
          "DELETE FROM organization_memberships WHERE user_id = (SELECT id FROM users WHERE email = $1)",
          [email.trim().toLowerCase()],
        );
      } finally {
        await client.end();
      }
    },
    stop: async () => {
      if (child.exitCode !== null) {
        return;
      }
      const exited = Promise.withResolvers<void>();
      child.once("exit", () => exited.resolve());
      child.kill();
      await exited.promise;
    },
  };
}

// Test-scoped fixtures. Every test gets a fresh database and server, its own
// random leak markers, and automatic CSP, accessibility and leak checks.
type Fixtures = {
  scytaleServer: ScytaleServer;
  markers: LeakMarkers;
  leakCollector: LeakCollector;
  api: ApiClient;
  user: TestUser;
  qualityGuard: undefined;
};

export const test = base.extend<Fixtures>({
  // biome-ignore lint/correctness/noEmptyPattern: Playwright requires an object destructuring pattern for a fixture function.
  scytaleServer: async ({}, use) => {
    const adminURL = process.env.SCYTALE_TEST_DATABASE_URL;
    if (!adminURL) {
      throw new Error("SCYTALE_TEST_DATABASE_URL is required for e2e tests");
    }
    const database = await createDatabase(adminURL);
    let server: ScytaleServer | undefined;
    try {
      server = await startServer(database.url);
      await use(server);
    } finally {
      await server?.stop();
      await dropDatabase(adminURL, database.name);
    }
  },

  // biome-ignore lint/correctness/noEmptyPattern: Playwright requires an object destructuring pattern for a fixture function.
  markers: async ({}, use) => {
    await use(newLeakMarkers());
  },

  // biome-ignore lint/correctness/noEmptyPattern: Playwright requires an object destructuring pattern for a fixture function.
  leakCollector: async ({}, use) => {
    const collector: LeakCollector = {
      surfaces: [],
      record(name, text) {
        collector.surfaces.push({ name, text });
      },
    };
    await use(collector);
  },

  // A bootstrapped User for tests that need a signed-in browser. The password
  // is the test's password marker, which must never appear in logs, bodies or
  // audit rows.
  user: async ({ scytaleServer, markers }, use) => {
    const user: TestUser = {
      name: "Ada Lovelace",
      email: "ada@example.com",
      password: markers.password,
    };
    await scytaleServer.bootstrap({
      name: user.name,
      email: user.email,
      organization: "Acme Corp",
      password: user.password,
    });
    await use(user);
  },

  api: async ({ playwright, scytaleServer, markers, leakCollector }, use) => {
    const context = await playwright.request.newContext({
      baseURL: scytaleServer.baseURL,
      extraHTTPHeaders: markerHeaders(markers),
    });
    const call = async (
      method: "GET" | "POST",
      requestPath: string,
      init?: ApiRequestInit,
    ): Promise<ApiResponse> => {
      const response = await context.fetch(requestPath, {
        method,
        headers: init?.headers,
        ...(init?.data !== undefined ? { data: init.data } : {}),
      });
      const headers = response.headers();
      const body = await response.text();
      const label = `${method} ${new URL(requestPath, scytaleServer.baseURL).pathname}`;
      leakCollector.record(
        `API response headers for ${label}`,
        Object.entries(headers)
          .map(([name, value]) => `${name}: ${value}`)
          .join("\n"),
      );
      leakCollector.record(`API response body for ${label}`, body);
      return { status: response.status(), headers, body };
    };
    await use({
      get: (requestPath, init) => call("GET", requestPath, init),
      post: (requestPath, init) => call("POST", requestPath, init),
    });
    await context.dispose();
  },

  // Automatic guard: plants marker headers on every browser request, collects
  // CSP violations across every navigation, checks the final page state for
  // accessibility problems, and scans server logs, response headers, response
  // bodies, URLs and page HTML for planted markers after every test.
  qualityGuard: [
    async ({ context, page, scytaleServer, markers, leakCollector }, use) => {
      await context.setExtraHTTPHeaders(markerHeaders(markers));

      const cspViolations: string[] = [];
      await context.exposeBinding("__scytaleReportCspViolation", (_source, entry: unknown) => {
        cspViolations.push(String(entry));
      });
      await context.addInitScript(() => {
        const scope = window as unknown as {
          __scytaleReportCspViolation?: (entry: string) => void;
          __scytaleCspPending?: string[];
        };
        scope.__scytaleCspPending = [];
        const report = (entry: string) => {
          if (typeof scope.__scytaleReportCspViolation === "function") {
            scope.__scytaleReportCspViolation(entry);
          } else {
            scope.__scytaleCspPending?.push(entry);
          }
        };
        document.addEventListener("securitypolicyviolation", (event) => {
          report(
            `${event.violatedDirective} blocked ${event.blockedURI || "(inline)"} at ${
              event.sourceFile || document.location.href
            }:${event.lineNumber}`,
          );
        });
        document.addEventListener("DOMContentLoaded", () => {
          for (const entry of scope.__scytaleCspPending?.splice(0) ?? []) {
            scope.__scytaleReportCspViolation?.(entry);
          }
        });
      });

      const pending: Promise<void>[] = [];
      page.on("response", (response) => {
        const url = response.url();
        const urlLabel = new URL(url).pathname;
        leakCollector.record(
          `response headers for ${urlLabel}`,
          Object.entries(response.headers())
            .map(([name, value]) => `${name}: ${value}`)
            .join("\n"),
        );
        if (response.status() >= 400 || url.includes("/api/")) {
          pending.push(
            response
              .text()
              .then(
                (body) => {
                  leakCollector.record(`response body for ${urlLabel}`, body);
                },
                () => undefined,
              )
              .catch(() => undefined),
          );
        }
      });

      await use(undefined);

      await Promise.allSettled(pending);
      if (!page.isClosed()) {
        const url = page.url();
        leakCollector.record("page URL", url);
        try {
          leakCollector.record("page HTML", await page.content());
        } catch {
          // The page went away during teardown.
        }
        if (url.startsWith("http")) {
          await expectAccessible(page);
        }
      }

      expect(cspViolations, "CSP violations").toEqual([]);

      leakCollector.record("server logs", scytaleServer.logs());
      leakCollector.record("audit event rows", (await scytaleServer.auditRows()).join("\n"));
      for (const surface of leakCollector.surfaces) {
        const hit = findMarker(surface.text, markers);
        expect(hit, `${surface.name} contains planted ${hit}`).toBe("");
      }
    },
    { auto: true },
  ],
});

export { expect };
