// Sample that must fail the feature-boundaries rule: an import resolved from
// the Vite root via an absolute /src/ path into another feature.
import { organizationPageTitle } from "/src/features/organizations/page";

export function sample(): string {
  return organizationPageTitle;
}
