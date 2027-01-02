import { useState, useSyncExternalStore } from "react";
import { Button } from "@/components/ui/button";
import { dismissToast, getToasts, subscribeToasts } from "@/lib/toast";

function CopyRequestIdButton({ requestId }: { requestId: string }) {
  const [copied, setCopied] = useState(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(requestId);
      setCopied(true);
    } catch {
      // Clipboard access can be blocked (for example on plain HTTP); the
      // request ID stays visible and selectable.
      setCopied(false);
    }
  }

  return (
    <Button type="button" variant="outline" size="xs" onClick={() => void copy()}>
      {copied ? "Copied" : "Copy request ID"}
    </Button>
  );
}

/** Fixed notification region for failed actions. Each toast carries its request ID. */
export function Toaster() {
  const toasts = useSyncExternalStore(subscribeToasts, getToasts);
  if (toasts.length === 0) {
    return null;
  }
  return (
    <section
      aria-label="Notifications"
      className="fixed right-4 bottom-4 z-50 flex w-[min(24rem,calc(100vw-2rem))] flex-col gap-2"
    >
      {toasts.map((toast) => (
        <section
          key={toast.id}
          role="alert"
          aria-label={toast.title}
          className="rounded-lg border bg-card p-3 text-sm text-card-foreground shadow-lg"
        >
          <div className="flex items-start justify-between gap-3">
            <div className="flex min-w-0 flex-col gap-1">
              <p className="font-medium">{toast.title}</p>
              {toast.message ? <p className="text-muted-foreground">{toast.message}</p> : null}
              {toast.requestId ? (
                <p>
                  Request ID: <code className="font-mono break-all">{toast.requestId}</code>
                </p>
              ) : null}
            </div>
            <div className="flex shrink-0 flex-col items-end gap-1">
              {toast.requestId ? <CopyRequestIdButton requestId={toast.requestId} /> : null}
              <Button
                type="button"
                variant="ghost"
                size="xs"
                aria-label="Dismiss notification"
                onClick={() => dismissToast(toast.id)}
              >
                Dismiss
              </Button>
            </div>
          </div>
        </section>
      ))}
    </section>
  );
}
