import { useId } from "react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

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
    <Alert
      variant="destructive"
      aria-labelledby={headingId}
      className="flex max-w-xl flex-col items-stretch gap-3 p-4"
    >
      <AlertTitle id={headingId}>
        <h2>{title}</h2>
      </AlertTitle>
      <AlertDescription>
        <p>{message}</p>
        {requestId ? (
          <p>
            Request ID: <code className="font-mono">{requestId}</code>
          </p>
        ) : null}
      </AlertDescription>
      <div>
        <Button type="button" onClick={onAction}>
          {actionLabel}
        </Button>
      </div>
    </Alert>
  );
}
