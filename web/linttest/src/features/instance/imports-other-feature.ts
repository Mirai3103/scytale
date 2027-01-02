// Sample that must fail the feature-boundaries rule: a feature importing from
// another feature, including through a relative "../" path.
import { organizationPageTitle } from "../organizations/page";

export function sample(): string {
  return organizationPageTitle;
}
