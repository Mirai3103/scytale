import { useEffect } from "react";
import { NotFoundPage } from "@/components/not-found-page";
import { PageError } from "@/components/page-error";
import { PageLoading } from "@/components/page-loading";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { problemOf, requestIdOf } from "@/lib/problem";
import { setLastOrganizationId } from "@/lib/storage";
import { useOrganization } from "./api";

/**
 * The Projects page for one Organization. Until Projects exist it is an empty
 * state without a create button. A missing, malformed or foreign Organization
 * shows the same not-found page as a missing route.
 */
export function ProjectsPage({ organizationId }: { organizationId: string }) {
  const organization = useOrganization(organizationId);

  useEffect(() => {
    if (organization.data) {
      setLastOrganizationId(organization.data.id);
    }
  }, [organization.data]);

  if (organization.isPending) {
    return <PageLoading />;
  }

  if (organization.isError) {
    const status = problemOf(organization.error)?.status;
    if (status === 400 || status === 404) {
      return <NotFoundPage />;
    }
    return (
      <PageError
        title="Could not load this Organization"
        message="Scytale could not read this Organization. Check your connection and try again."
        actionLabel="Retry"
        onAction={() => void organization.refetch()}
        requestId={requestIdOf(organization.error)}
      />
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <h1 className="font-heading text-xl font-semibold">Projects</h1>
      <Card>
        <CardHeader>
          <CardTitle>
            <h2 className="text-base font-medium">No projects yet</h2>
          </CardTitle>
          <CardDescription>
            Projects in this Organization will appear here once they are created.
          </CardDescription>
        </CardHeader>
      </Card>
    </div>
  );
}
