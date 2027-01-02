import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterAll, afterEach, beforeAll } from "vitest";
import { resetSessionSync } from "../lib/session-sync";
import { clearToasts } from "../lib/toast";
import "../lib/zod-config";
import { installMatchMedia, resetMatchMedia } from "./match-media";
import { server } from "./server";

installMatchMedia();

beforeAll(() => {
  server.listen({ onUnhandledFrame: "error" });
});

afterEach(() => {
  server.resetHandlers();
  cleanup();
  resetSessionSync();
  clearToasts();
  resetMatchMedia();
  installMatchMedia();
  window.localStorage.clear();
  document.documentElement.removeAttribute("data-theme");
  document.documentElement.style.colorScheme = "";
});

afterAll(() => {
  server.close();
});
