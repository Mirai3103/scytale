import { zodResolver } from "@hookform/resolvers/zod";
import { type QueryClient, useQueryClient } from "@tanstack/react-query";
import { useId } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import type { InstanceStatusBody, SetupBody } from "@/api/generated";
import { getCurrentUserQueryKey } from "@/api/generated/@tanstack/react-query.gen";
import { ThemeToggle } from "@/components/theme-toggle";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { applyFieldErrors } from "@/lib/form-errors";
import { problemOf } from "@/lib/problem";
import { dismissToastsByTitle, showToast } from "@/lib/toast";
import { instanceStatusQueryKey, useInstanceStatus, useSetupInstance } from "./api";

function hasControlCharacter(value: string): boolean {
  for (const character of value) {
    const code = character.codePointAt(0) ?? 0;
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}

function runeLength(value: string): number {
  return Array.from(value).length;
}

function setupSchema(tokenRequired: boolean) {
  return z.object({
    name: z
      .string()
      .min(1, "Enter your name.")
      .refine((value) => value.trim().length > 0, "Enter your name.")
      .refine((value) => runeLength(value) <= 64, "Name must be 1 to 64 characters."),
    email: z
      .string()
      .min(1, "Enter your email address.")
      .refine((value) => value.length <= 254, "Email must be at most 254 characters."),
    password: z
      .string()
      .min(1, "Enter a password.")
      .min(12, "Password must be at least 12 characters.")
      .refine((value) => runeLength(value) <= 128, "Password must be at most 128 characters.")
      .refine(
        (value) => !hasControlCharacter(value),
        "Password must not contain control characters.",
      ),
    organization_name: z
      .string()
      .min(1, "Enter an Organization name.")
      .refine((value) => value.trim().length > 0, "Enter an Organization name.")
      .refine((value) => runeLength(value) <= 64, "Organization name must be 1 to 64 characters."),
    bootstrap_token: tokenRequired ? z.string().min(1, "Enter the bootstrap token.") : z.string(),
  });
}

type SetupValues = {
  name: string;
  email: string;
  password: string;
  organization_name: string;
  bootstrap_token: string;
};

const SETUP_FIELD_LOCATIONS = {
  name: ["body.name", "name"],
  email: ["body.email", "email"],
  password: ["body.password", "password"],
  organization_name: ["body.organization_name", "organization_name"],
  bootstrap_token: ["body.bootstrap_token", "bootstrap_token"],
} as const;

function markInstanceInitialized(queryClient: QueryClient, tokenRequired: boolean) {
  const current = queryClient.getQueryData<InstanceStatusBody>(instanceStatusQueryKey());
  queryClient.setQueryData(instanceStatusQueryKey(), {
    initialized: true,
    bootstrap_token_required: current?.bootstrap_token_required ?? tokenRequired,
  });
}

/**
 * Browser setup page. Claiming the Instance flips the cached Instance status to
 * initialized and stores the created User, so the routing gate moves to the
 * signed-in home page. A losing concurrent submission marks the Instance
 * initialized too; the gate then sends the visitor to /login because no session
 * was started.
 */
export function SetupPage() {
  const queryClient = useQueryClient();
  const status = useInstanceStatus();
  const setup = useSetupInstance();
  const tokenRequired = status.data?.bootstrap_token_required ?? false;
  const nameId = useId();
  const emailId = useId();
  const passwordId = useId();
  const organizationId = useId();
  const tokenId = useId();
  const {
    register,
    handleSubmit,
    setError,
    reset,
    formState: { errors, isSubmitting },
  } = useForm<SetupValues>({
    resolver: zodResolver(setupSchema(tokenRequired)),
    defaultValues: {
      name: "",
      email: "",
      password: "",
      organization_name: "",
      bootstrap_token: "",
    },
  });

  async function onSubmit(values: SetupValues) {
    try {
      const body: SetupBody = {
        name: values.name,
        email: values.email,
        password: values.password,
        organization_name: values.organization_name,
        ...(tokenRequired ? { bootstrap_token: values.bootstrap_token } : {}),
      };
      const user = await setup.mutateAsync({ body });
      dismissToastsByTitle("Setup failed");
      dismissToastsByTitle("Setup already completed");
      reset();
      queryClient.setQueryData(getCurrentUserQueryKey(), user);
      markInstanceInitialized(queryClient, tokenRequired);
    } catch (error) {
      const problem = problemOf(error);
      if (problem?.status === 409) {
        markInstanceInitialized(queryClient, tokenRequired);
        showToast({
          title: "Setup already completed",
          message: "This Instance has already been set up. Sign in to continue.",
          requestId: problem.request_id,
        });
        return;
      }
      const hasFieldError = problem
        ? applyFieldErrors(
            problem,
            (field, fieldError) => setError(field, fieldError),
            SETUP_FIELD_LOCATIONS,
          )
        : false;
      showToast({
        title: "Setup failed",
        message: problem
          ? hasFieldError
            ? "Check the highlighted fields."
            : problem.detail
          : "Check your connection and try again.",
        ...(problem ? { requestId: problem.request_id } : {}),
      });
    }
  }

  return (
    <div className="flex min-h-screen flex-col">
      <header className="flex items-center justify-between gap-4 border-b px-6 py-3">
        <span className="font-heading font-semibold tracking-wide">Scytale</span>
        <ThemeToggle />
      </header>
      <main className="flex flex-1 items-start justify-center px-6 py-12">
        <Card className="w-full max-w-md">
          <CardHeader>
            <CardTitle>
              <h1 className="text-lg font-semibold">Set up Scytale</h1>
            </CardTitle>
            <CardDescription>
              Create the first Instance Admin User and the first Organization.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form
              className="flex flex-col gap-4"
              onSubmit={handleSubmit(onSubmit)}
              noValidate
              aria-label="Set up Scytale"
            >
              <div className="flex flex-col gap-1.5">
                <label htmlFor={nameId} className="text-sm font-medium">
                  Name
                </label>
                <Input
                  id={nameId}
                  type="text"
                  autoComplete="name"
                  aria-invalid={errors.name ? true : undefined}
                  aria-describedby={errors.name ? `${nameId}-error` : undefined}
                  {...register("name")}
                />
                {errors.name?.message ? (
                  <p id={`${nameId}-error`} className="text-destructive text-sm">
                    {errors.name.message}
                  </p>
                ) : null}
              </div>
              <div className="flex flex-col gap-1.5">
                <label htmlFor={emailId} className="text-sm font-medium">
                  Email
                </label>
                <Input
                  id={emailId}
                  type="text"
                  inputMode="email"
                  autoComplete="email"
                  autoCapitalize="none"
                  spellCheck={false}
                  aria-invalid={errors.email ? true : undefined}
                  aria-describedby={errors.email ? `${emailId}-error` : undefined}
                  {...register("email")}
                />
                {errors.email?.message ? (
                  <p id={`${emailId}-error`} className="text-destructive text-sm">
                    {errors.email.message}
                  </p>
                ) : null}
              </div>
              <div className="flex flex-col gap-1.5">
                <label htmlFor={passwordId} className="text-sm font-medium">
                  Password
                </label>
                <Input
                  id={passwordId}
                  type="password"
                  autoComplete="new-password"
                  aria-invalid={errors.password ? true : undefined}
                  aria-describedby={errors.password ? `${passwordId}-error` : undefined}
                  {...register("password")}
                />
                {errors.password?.message ? (
                  <p id={`${passwordId}-error`} className="text-destructive text-sm">
                    {errors.password.message}
                  </p>
                ) : null}
              </div>
              <div className="flex flex-col gap-1.5">
                <label htmlFor={organizationId} className="text-sm font-medium">
                  Organization name
                </label>
                <Input
                  id={organizationId}
                  type="text"
                  autoComplete="organization"
                  aria-invalid={errors.organization_name ? true : undefined}
                  aria-describedby={
                    errors.organization_name ? `${organizationId}-error` : undefined
                  }
                  {...register("organization_name")}
                />
                {errors.organization_name?.message ? (
                  <p id={`${organizationId}-error`} className="text-destructive text-sm">
                    {errors.organization_name.message}
                  </p>
                ) : null}
              </div>
              {tokenRequired ? (
                <div className="flex flex-col gap-1.5">
                  <label htmlFor={tokenId} className="text-sm font-medium">
                    Bootstrap token
                  </label>
                  <Input
                    id={tokenId}
                    type="password"
                    autoComplete="off"
                    spellCheck={false}
                    aria-invalid={errors.bootstrap_token ? true : undefined}
                    aria-describedby={
                      errors.bootstrap_token
                        ? `${tokenId}-error ${tokenId}-hint`
                        : `${tokenId}-hint`
                    }
                    {...register("bootstrap_token")}
                  />
                  {errors.bootstrap_token?.message ? (
                    <p id={`${tokenId}-error`} className="text-destructive text-sm">
                      {errors.bootstrap_token.message}
                    </p>
                  ) : null}
                  <p id={`${tokenId}-hint`} className="text-muted-foreground text-xs">
                    Enter the bootstrap token configured by the server operator in{" "}
                    <code>SCYTALE_BOOTSTRAP_TOKEN</code> or{" "}
                    <code>SCYTALE_BOOTSTRAP_TOKEN_FILE</code>. If no token is configured, ask the
                    operator to set one and restart, or to run <code>scytale-server bootstrap</code>{" "}
                    on the host.
                  </p>
                </div>
              ) : null}
              <Button type="submit" className="w-full" disabled={isSubmitting}>
                Set up Scytale
              </Button>
            </form>
          </CardContent>
        </Card>
      </main>
    </div>
  );
}
