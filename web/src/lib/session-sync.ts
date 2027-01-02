// Cross-tab sign-out and local session-expiry notifications. No credential is
// ever written to browser storage: other tabs learn about logout through a
// BroadcastChannel.

const CHANNEL_NAME = "scytale.auth";

type AuthMessage = { type: "logout" };

type Listener = () => void;

const unauthorizedListeners = new Set<Listener>();
const logoutListeners = new Set<Listener>();

export function onUnauthorized(listener: Listener): () => void {
  unauthorizedListeners.add(listener);
  return () => {
    unauthorizedListeners.delete(listener);
  };
}

export function emitUnauthorized(): void {
  for (const listener of [...unauthorizedListeners]) {
    listener();
  }
}

let channel: BroadcastChannel | undefined;

function ensureChannel(): BroadcastChannel | undefined {
  if (channel !== undefined) {
    return channel;
  }
  if (typeof BroadcastChannel === "undefined") {
    return undefined;
  }
  channel = new BroadcastChannel(CHANNEL_NAME);
  channel.addEventListener("message", (event: MessageEvent) => {
    const data = event.data as AuthMessage | null;
    if (data?.type === "logout") {
      for (const listener of [...logoutListeners]) {
        listener();
      }
    }
  });
  return channel;
}

export function subscribeLogout(listener: Listener): () => void {
  logoutListeners.add(listener);
  ensureChannel();
  return () => {
    logoutListeners.delete(listener);
  };
}

/** Tell other tabs that this tab signed out. */
export function broadcastLogout(): void {
  ensureChannel()?.postMessage({ type: "logout" } satisfies AuthMessage);
}

/** Close the shared channel and drop listeners; used between tests. */
export function resetSessionSync(): void {
  channel?.close();
  channel = undefined;
  unauthorizedListeners.clear();
  logoutListeners.clear();
}
