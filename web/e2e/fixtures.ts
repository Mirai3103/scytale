import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { test as base, expect } from "@playwright/test";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
// `task build` writes bin/scytale-server; on Windows an explicit .exe build may exist too.
const binary = [
  path.join(repoRoot, "bin", "scytale-server"),
  `${path.join(repoRoot, "bin", "scytale-server")}.exe`,
].find((candidate) => fs.existsSync(candidate));

export type ScytaleServer = {
  baseURL: string;
  /** All server log lines emitted so far, in order. */
  logs: () => string;
  stop: () => Promise<void>;
};

type LogEntry = { msg?: string; address?: string };

async function startServer(): Promise<ScytaleServer> {
  const databaseURL = process.env.SCYTALE_TEST_DATABASE_URL;
  if (!databaseURL) {
    throw new Error("SCYTALE_TEST_DATABASE_URL is required for e2e tests");
  }
  if (!binary) {
    throw new Error("server binary not found in bin/; run task e2e to build it first");
  }

  const lines: string[] = [];
  const child = spawn(binary, [], {
    cwd: repoRoot,
    env: {
      ...process.env,
      SCYTALE_DATABASE_URL: databaseURL,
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

export type Markers = { password: string; token: string; key: string };

export function newMarkers(): Markers {
  const hex = (bytes: number) => crypto.randomBytes(bytes).toString("hex");
  return {
    password: `pw-${hex(12)} /+=`,
    token: `tok-${hex(16)}`,
    key: `key-${hex(16)}`,
  };
}

// Mirrors internal/testleak: a marker must not appear raw, URL-encoded or
// base64-encoded in any surface a User or operator can see.
export function findMarker(text: string, markers: Markers): string | undefined {
  const forms = (value: string) => [
    value,
    encodeURIComponent(value),
    encodeURIComponent(value).replace(/%20/g, "+"),
    Buffer.from(value).toString("base64"),
    Buffer.from(value).toString("base64url"),
  ];
  for (const [kind, value] of Object.entries(markers)) {
    for (const form of forms(value)) {
      if (text.includes(form)) {
        return `${kind} marker`;
      }
    }
  }
  return undefined;
}

// biome-ignore lint/complexity/noBannedTypes: Playwright needs an empty test-fixture type to declare a worker-scoped fixture.
export const test = base.extend<{}, { scytaleServer: ScytaleServer }>({
  scytaleServer: [
    // biome-ignore lint/correctness/noEmptyPattern: Playwright requires an object destructuring pattern for a fixture function.
    async ({}, use) => {
      const server = await startServer();
      await use(server);
      await server.stop();
    },
    { scope: "worker" },
  ],
});

export { expect };
