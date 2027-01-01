// Sample that must fail the feature-boundaries rule: an import through the
// "@/..." alias into another feature.
import { organizationPageTitle } from "@/features/organizations/page";

export function sample(): string {
  return organizationPageTitle;
}
