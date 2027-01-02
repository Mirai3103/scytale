// A small store for transient failure notifications. Failed actions show a
// toast with the request ID so the operator can find the cause in the logs.

export type Toast = {
  id: number;
  title: string;
  message?: string;
  requestId?: string;
};

export type ToastInput = {
  title: string;
  message?: string;
  requestId?: string;
};

/** Maximum visible toasts; older ones drop when new actions fail. */
export const MAX_TOASTS = 4;

let nextId = 1;
let toasts: Toast[] = [];
const listeners = new Set<() => void>();

function emit(): void {
  for (const listener of [...listeners]) {
    listener();
  }
}

export function subscribeToasts(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function getToasts(): Toast[] {
  return toasts;
}

/**
 * Shows a toast. A toast with the same title is replaced so repeated failures
 * of one action show only the latest request ID; the stack never exceeds
 * MAX_TOASTS.
 */
export function showToast(input: ToastInput): number {
  const toast: Toast = {
    id: nextId,
    title: input.title,
    ...(input.message !== undefined ? { message: input.message } : {}),
    ...(input.requestId !== undefined ? { requestId: input.requestId } : {}),
  };
  nextId += 1;
  const withoutDuplicate = toasts.filter((existing) => existing.title !== input.title);
  const next = [...withoutDuplicate, toast];
  toasts = next.length > MAX_TOASTS ? next.slice(next.length - MAX_TOASTS) : next;
  emit();
  return toast.id;
}

export function dismissToast(id: number): void {
  const next = toasts.filter((toast) => toast.id !== id);
  if (next.length === toasts.length) {
    return;
  }
  toasts = next;
  emit();
}

/** Dismiss every toast with this title; used when an action later succeeds. */
export function dismissToastsByTitle(title: string): void {
  const next = toasts.filter((toast) => toast.title !== title);
  if (next.length === toasts.length) {
    return;
  }
  toasts = next;
  emit();
}

/** Clear every toast; used by tests. */
export function clearToasts(): void {
  if (toasts.length === 0) {
    return;
  }
  toasts = [];
  emit();
}
