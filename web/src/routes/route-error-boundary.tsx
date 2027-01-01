import type { ErrorComponentProps } from "@tanstack/react-router";
import { PageError } from "../components/page-error";
import { isChunkLoadError } from "../lib/errors";
import { reloadPage } from "../lib/reload";

/**
 * Route error boundary. A failed chunk load offers a reload and never reloads
 * on its own; any other page load failure offers a retry.
 */
export function RouteErrorBoundary({ error, reset }: ErrorComponentProps) {
  if (isChunkLoadError(error)) {
    return (
      <PageError
        title="A newer version of Scytale is available"
        message="Part of the page could not load. Reload to get the latest version."
        actionLabel="Reload"
        onAction={reloadPage}
      />
    );
  }
  return (
    <PageError
      title="This page failed to load"
      message="Something went wrong while loading this page."
      actionLabel="Retry"
      onAction={() => reset()}
    />
  );
}
