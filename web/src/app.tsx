import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";
import { useState } from "react";
import { configureApiClient } from "./api/client";
import { Toaster } from "./components/toaster";
import { isSessionExpired } from "./lib/problem";
import { emitUnauthorized } from "./lib/session-sync";
import { router } from "./router";

configureApiClient();

function handleSessionError(error: unknown, client: QueryClient): void {
  if (!isSessionExpired(error)) {
    return;
  }
  client.clear();
  emitUnauthorized();
}

export function createQueryClient(): QueryClient {
  let client!: QueryClient;
  client = new QueryClient({
    queryCache: new QueryCache({
      onError: (error, query) => {
        if (query.meta?.ignoreSessionExpiry === true) {
          return;
        }
        if (client) {
          handleSessionError(error, client);
        }
      },
    }),
    mutationCache: new MutationCache({
      onError: (error, _variables, _onMutateResult, mutation) => {
        if (mutation.meta?.ignoreSessionExpiry === true) {
          return;
        }
        if (client) {
          handleSessionError(error, client);
        }
      },
    }),
    defaultOptions: {
      queries: {
        retry: false,
        refetchOnWindowFocus: false,
        staleTime: 30_000,
      },
      mutations: {
        retry: false,
      },
    },
  });
  return client;
}

export function App() {
  const [queryClient] = useState(createQueryClient);
  return (
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
      <Toaster />
    </QueryClientProvider>
  );
}
