import { Navigate } from "@tanstack/react-router";
import { PageError } from "@/components/page-error";
import { PageLoading } from "@/components/page-loading";
import { requestIdOf } from "@/lib/problem";
import { getLastOrganizationId } from "@/lib/storage";
import { useOrganizations } from "./api";
import { NoAccessPage } from "./no-access-page";

/**
 * `/` opens the last-used Organization when the Principal still holds an
 * Organization Membership in it, then the first Organization (the server
 * orders them by slug), then the "no access yet" page.
 */
export function LandingPage() {
  const organizations = useOrganizations();

  if (organizations.isPending) {
    return <PageLoading />;
  }

  if (organizations.isError) {
    return (
      <PageError
        title="Could not load your Organizations"
        message="Scytale could not read your Organizations. Check your connection and try again."
        actionLabel="Retry"
        onAction={() => void organizations.refetch()}
        requestId={requestIdOf(organizations.error)}
      />
    );
  }

  if (organizations.data.length === 0) {
    return <NoAccessPage />;
  }

  const lastUsed = getLastOrganizationId();
  const target =
    organizations.data.find((organization) => organization.id === lastUsed) ??
    organizations.data[0];
  if (!target) {
    return <NoAccessPage />;
  }
  return <Navigate to="/orgs/$orgId/projects" params={{ orgId: target.id }} replace />;
}
