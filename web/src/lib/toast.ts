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

export function showToast(input: ToastInput): number {
  const toast: Toast = {
    id: nextId,
    title: input.title,
    ...(input.message !== undefined ? { message: input.message } : {}),
    ...(input.requestId !== undefined ? { requestId: input.requestId } : {}),
  };
  nextId += 1;
  toasts = [...toasts, toast];
  emit();
  return toast.id;
}

export function dismissToast(id: number): void {
  toasts = toasts.filter((toast) => toast.id !== id);
  emit();
}

/** Clear every toast; used by tests. */
export function clearToasts(): void {
  toasts = [];
  emit();
}
