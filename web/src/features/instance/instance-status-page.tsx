import { PageError } from "@/components/page-error";
import { PageLoading } from "@/components/page-loading";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { requestIdOf } from "@/lib/problem";
import { useInstanceStatus } from "./api";

/** Home page: reports whether this Instance has been set up. */
export function InstanceStatusPage() {
  const status = useInstanceStatus();

  if (status.isPending) {
    return <PageLoading />;
  }

  if (status.isError) {
    return (
      <PageError
        title="Could not load the Instance status"
        message="Scytale could not read the Instance status. Check your connection and try again."
        actionLabel="Retry"
        onAction={() => void status.refetch()}
        requestId={requestIdOf(status.error)}
      />
    );
  }

  const { initialized, bootstrap_token_required: bootstrapTokenRequired } = status.data;
  return (
    <Card className="max-w-xl">
      <CardHeader>
        <CardTitle>
          <h1 className="text-lg font-semibold" id="instance-status-title">
            Scytale
          </h1>
        </CardTitle>
        <CardDescription>
          {initialized
            ? "This Instance is set up and ready to use."
            : "This Instance is not set up yet."}
        </CardDescription>
      </CardHeader>
      <CardContent>
        <dl className="flex flex-col">
          <div className="flex items-baseline justify-between gap-4 py-2">
            <dt className="text-muted-foreground">Initialized</dt>
            <dd className="font-medium">{initialized ? "Yes" : "No"}</dd>
          </div>
          <div className="flex items-baseline justify-between gap-4 py-2">
            <dt className="text-muted-foreground">Bootstrap token required for setup</dt>
            <dd className="font-medium">{bootstrapTokenRequired ? "Yes" : "No"}</dd>
          </div>
        </dl>
      </CardContent>
    </Card>
  );
}
