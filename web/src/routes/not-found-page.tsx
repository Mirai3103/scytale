import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

/** Shown for unknown URLs. The message is the same whether the page is missing or access is denied. */
export function NotFoundPage() {
  return (
    <Card className="max-w-xl">
      <CardHeader>
        <CardTitle>
          <h1 id="not-found-title">Not found, or you don't have access</h1>
        </CardTitle>
        <CardDescription>
          Check the address, or ask an Instance Admin for access to this Organization.
        </CardDescription>
      </CardHeader>
    </Card>
  );
}
