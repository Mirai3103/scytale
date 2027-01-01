import AxeBuilder from "@axe-core/playwright";
import { expect, type Page } from "@playwright/test";

type CspWindow = Window & { __cspViolations?: string[] };

// Runs before page scripts so every CSP violation is recorded, including
// violations during the first paint.
function recordCspViolations(): void {
  const scope = window as CspWindow;
  scope.__cspViolations = [];
  document.addEventListener("securitypolicyviolation", (event) => {
    scope.__cspViolations?.push(
      `${event.violatedDirective} blocked ${event.blockedURI || "(inline)"} at ${event.sourceFile}:${event.lineNumber}`,
    );
  });
}

/** Install CSP violation collection before the first navigation. */
export async function installQualityChecks(page: Page): Promise<void> {
  await page.addInitScript(recordCspViolations);
}

/** Fail when the page has CSP violations or WCAG 2.1 AA accessibility problems. */
export async function expectPageHealthy(page: Page): Promise<void> {
  await page.waitForLoadState("networkidle");
  const violations = await page.evaluate(() => (window as CspWindow).__cspViolations ?? []);
  expect(violations, "CSP violations").toEqual([]);
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  const problems = results.violations.map(
    (violation) => `${violation.id}: ${violation.help} (${violation.nodes.length} nodes)`,
  );
  expect(problems, "accessibility violations").toEqual([]);
}
