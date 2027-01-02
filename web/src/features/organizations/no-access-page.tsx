import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

/** Shown on / when the signed-in User belongs to no Organization yet. */
export function NoAccessPage() {
  return (
    <Card className="max-w-xl">
      <CardHeader>
        <CardTitle>
          <h1 className="text-lg font-semibold">No access yet</h1>
        </CardTitle>
        <CardDescription>
          You don't belong to any Organization yet. Ask an Instance Admin to give you access to one.
        </CardDescription>
      </CardHeader>
    </Card>
  );
}
