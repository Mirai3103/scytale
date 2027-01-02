import { useRouter } from "@tanstack/react-router";
import { ChevronsUpDown } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { setLastOrganizationId } from "@/lib/storage";
import { useOrganizations } from "./api";

type OrganizationSwitcherProps = {
  currentOrganizationId?: string | undefined;
  onNavigate?: (() => void) | undefined;
};

/**
 * Lists only the Organizations where the Principal holds an Organization
 * Membership. Choosing one goes to its Projects page and remembers it as the
 * last-used Organization.
 */
export function OrganizationSwitcher({
  currentOrganizationId,
  onNavigate,
}: OrganizationSwitcherProps) {
  const organizations = useOrganizations();
  const router = useRouter();

  if (organizations.isPending) {
    return (
      <Button
        type="button"
        variant="ghost"
        disabled
        className="min-h-11 w-full justify-between gap-2 px-2 md:min-h-9"
      >
        <span className="truncate">Loading Organizations</span>
        <span className="sr-only"> Organization switcher</span>
      </Button>
    );
  }

  if (organizations.isError || organizations.data.length === 0) {
    return null;
  }

  const current = organizations.data.find(
    (organization) => organization.id === currentOrganizationId,
  );

  function switchTo(organizationId: string) {
    setLastOrganizationId(organizationId);
    onNavigate?.();
    if (organizationId === currentOrganizationId) {
      return;
    }
    void router.navigate({
      to: "/orgs/$orgId/projects",
      params: { orgId: organizationId },
    });
  }

  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        render={
          <Button
            type="button"
            variant="ghost"
            className="min-h-11 w-full justify-between gap-2 px-2 md:min-h-9"
          />
        }
      >
        <span className="truncate">{current?.name ?? "Choose Organization"}</span>
        <ChevronsUpDown aria-hidden="true" className="size-4 shrink-0 text-muted-foreground" />
        <span className="sr-only"> Organization switcher</span>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="w-64">
        <DropdownMenuRadioGroup
          value={current?.id ?? null}
          onValueChange={(value) => {
            if (typeof value === "string") {
              switchTo(value);
            }
          }}
        >
          {organizations.data.map((organization) => (
            <DropdownMenuRadioItem
              key={organization.id}
              value={organization.id}
              closeOnClick
              className="min-h-11 md:min-h-8"
            >
              <span className="flex min-w-0 flex-col">
                <span className="truncate">{organization.name}</span>
                <span className="truncate text-xs text-muted-foreground">{organization.slug}</span>
              </span>
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
