import { QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router";
import { render } from "@testing-library/react";
import { configureApiClient } from "@/api/client";
import { createQueryClient } from "@/app";
import { Toaster } from "@/components/toaster";
import { createAppRouter } from "@/router";

configureApiClient();

/** Render the real router at a path with a fresh query client and the Toaster. */
export function renderAppAt(path: string) {
  const history = createMemoryHistory({ initialEntries: [path] });
  const router = createAppRouter(history);
  const queryClient = createQueryClient();
  const view = render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
      <Toaster />
    </QueryClientProvider>,
  );
  return { router, queryClient, ...view };
}
