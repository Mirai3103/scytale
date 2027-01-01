import { useId } from "react";

type PageErrorProps = {
  title: string;
  message: string;
  actionLabel: string;
  onAction: () => void;
  requestId?: string;
};

/** In-content error panel with one explicit action. */
export function PageError({ title, message, actionLabel, onAction, requestId }: PageErrorProps) {
  const headingId = useId();
  return (
    <section className="panel" role="alert" aria-labelledby={headingId}>
      <h2 id={headingId} className="panel-title">
        {title}
      </h2>
      <p className="panel-message">{message}</p>
      {requestId ? (
        <p className="panel-request-id">
          Request ID: <code>{requestId}</code>
        </p>
      ) : null}
      <button type="button" className="button" onClick={onAction}>
        {actionLabel}
      </button>
    </section>
  );
}
