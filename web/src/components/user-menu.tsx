import { useQueryClient } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import { ChevronsUpDown } from "lucide-react";
import type { UserBody } from "@/api/generated";
import { ThemeToggle } from "@/components/theme-toggle";
import { Button } from "@/components/ui/button";
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover";
import { useLogout } from "@/features/auth/api";
import { isSessionExpired, problemOf } from "@/lib/problem";
import { broadcastLogout } from "@/lib/session-sync";
import { showToast } from "@/lib/toast";

function initialsOf(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean);
  if (words.length === 0) {
    return "?";
  }
  return words
    .slice(0, 2)
    .map((word) => word[0]?.toUpperCase() ?? "")
    .join("");
}

function SignOutButton() {
  const mutation = useLogout();
  const queryClient = useQueryClient();
  const router = useRouter();

  async function finishSignOut() {
    queryClient.clear();
    broadcastLogout();
    await router.navigate({ to: "/login", search: {}, replace: true });
  }

  async function signOut() {
    let sessionEnded = false;
    try {
      await mutation.mutateAsync({});
      sessionEnded = true;
    } catch (error) {
      if (isSessionExpired(error)) {
        sessionEnded = true;
      } else {
        const problem = problemOf(error);
        showToast({
          title: "Sign out failed",
          message: problem?.detail ?? "Check your connection and try again.",
          ...(problem ? { requestId: problem.request_id } : {}),
        });
      }
    }
    if (sessionEnded) {
      await finishSignOut();
    }
  }

  return (
    <Button
      type="button"
      variant="outline"
      className="min-h-11 w-full justify-start md:min-h-8"
      onClick={() => void signOut()}
      disabled={mutation.isPending}
    >
      Sign out
    </Button>
  );
}

/**
 * The User menu at the bottom of the sidebar. It shows the signed-in User's
 * name and email, the theme control and sign out.
 */
export function UserMenu({ user }: { user: UserBody }) {
  return (
    <Popover>
      <PopoverTrigger
        render={
          <Button
            type="button"
            variant="ghost"
            className="min-h-11 w-full justify-start gap-2 px-2 md:min-h-9"
          />
        }
      >
        <span
          aria-hidden="true"
          className="flex size-7 shrink-0 items-center justify-center rounded-full bg-muted text-xs font-medium"
        >
          {initialsOf(user.name)}
        </span>
        <span className="min-w-0 flex-1 truncate text-left">{user.name}</span>
        <ChevronsUpDown aria-hidden="true" className="size-4 shrink-0 text-muted-foreground" />
        <span className="sr-only">User menu</span>
      </PopoverTrigger>
      <PopoverContent side="top" align="start" className="w-72">
        <PopoverHeader>
          <PopoverTitle>{user.name}</PopoverTitle>
          <PopoverDescription>{user.email}</PopoverDescription>
        </PopoverHeader>
        <ThemeToggle />
        <SignOutButton />
      </PopoverContent>
    </Popover>
  );
}
