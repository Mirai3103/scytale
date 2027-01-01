import { PageError } from "../../components/page-error";
import { requestIdOf, useInstanceStatus } from "./api";

/** Home page: reports whether this Instance has been set up. */
export function InstanceStatusPage() {
  const status = useInstanceStatus();

  if (status.isPending) {
    return (
      <section className="panel" aria-labelledby="instance-status-title" role="status">
        <h1 id="instance-status-title" className="page-title">
          Scytale
        </h1>
        <p className="panel-message">Checking the Instance status…</p>
      </section>
    );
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
    <section className="panel" aria-labelledby="instance-status-title">
      <h1 id="instance-status-title" className="page-title">
        Scytale
      </h1>
      <p className="panel-message">
        {initialized
          ? "This Instance is set up and ready to use."
          : "This Instance is not set up yet."}
      </p>
      <dl className="status-list">
        <div className="status-row">
          <dt>Initialized</dt>
          <dd>{initialized ? "Yes" : "No"}</dd>
        </div>
        <div className="status-row">
          <dt>Bootstrap token required for setup</dt>
          <dd>{bootstrapTokenRequired ? "Yes" : "No"}</dd>
        </div>
      </dl>
    </section>
  );
}
