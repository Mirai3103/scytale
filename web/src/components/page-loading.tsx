import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";

/** Placeholder shown while a lazily loaded page chunk is fetched. */
export function PageLoading() {
  return (
    <Card role="status" aria-label="Loading page" className="max-w-xl">
      <CardHeader>
        <Skeleton className="h-5 w-24" />
      </CardHeader>
      <CardContent className="flex flex-col gap-2">
        <Skeleton className="h-4 w-56" />
        <Skeleton className="h-4 w-40" />
      </CardContent>
    </Card>
  );
}
