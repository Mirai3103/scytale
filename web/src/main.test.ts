import { afterEach, describe, expect, it, vi } from "vitest";

describe("application boot", () => {
  afterEach(() => {
    vi.doUnmock("react-dom/client");
    vi.doUnmock("./app");
    vi.resetModules();
    document.body.innerHTML = "";
  });

  it("configures Zod jitless before rendering the app", async () => {
    document.body.innerHTML = '<div id="root"></div>';
    vi.resetModules();
    vi.doMock("react-dom/client", () => ({
      createRoot: () => ({ render: () => undefined }),
    }));
    vi.doMock("./app", () => ({ App: () => null }));
    const { z } = await import("zod");
    z.config({ jitless: false });
    expect(z.config().jitless).toBe(false);

    await import("./main");

    expect(z.config().jitless).toBe(true);
  });
});
