import { zodResolver } from "@hookform/resolvers/zod";
import { useQueryClient } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import { useId } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { ThemeToggle } from "@/components/theme-toggle";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { applyFieldErrors } from "@/lib/form-errors";
import { problemOf } from "@/lib/problem";
import { dismissToastsByTitle, showToast } from "@/lib/toast";
import { currentUserQueryKey, useLogin } from "./api";
import { safeReturnPath } from "./return-path";

const loginSchema = z.object({
  email: z.string().min(1, "Enter your email address."),
  password: z.string().min(1, "Enter your password."),
});

type LoginValues = z.infer<typeof loginSchema>;

type LoginPageProps = {
  redirect?: string;
};

const LOGIN_FIELD_LOCATIONS = {
  email: ["body.email", "email"],
  password: ["body.password", "password"],
} as const;

/** Email/password sign-in page. The server is authoritative; field errors map by location. */
export function LoginPage({ redirect }: LoginPageProps) {
  const router = useRouter();
  const queryClient = useQueryClient();
  const login = useLogin();
  const emailId = useId();
  const passwordId = useId();
  const {
    register,
    handleSubmit,
    setError,
    reset,
    formState: { errors, isSubmitting },
  } = useForm<LoginValues>({
    resolver: zodResolver(loginSchema),
    defaultValues: { email: "", password: "" },
  });

  async function onSubmit(values: LoginValues) {
    try {
      const user = await login.mutateAsync({ body: values });
      queryClient.setQueryData(currentUserQueryKey(), user);
      const target = safeReturnPath(redirect);
      dismissToastsByTitle("Sign in failed");
      reset();
      await router.navigate({ href: target, replace: true });
    } catch (error) {
      const problem = problemOf(error);
      const hasFieldError = problem
        ? applyFieldErrors(
            problem,
            (field, fieldError) => setError(field, fieldError),
            LOGIN_FIELD_LOCATIONS,
          )
        : false;
      showToast({
        title: "Sign in failed",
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
        <Card className="w-full max-w-sm">
          <CardHeader>
            <CardTitle>
              <h1 className="text-lg font-semibold">Sign in</h1>
            </CardTitle>
            <CardDescription>Use your Scytale email and password.</CardDescription>
          </CardHeader>
          <CardContent>
            <form
              className="flex flex-col gap-4"
              onSubmit={handleSubmit(onSubmit)}
              noValidate
              aria-label="Sign in"
            >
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
                  autoComplete="current-password"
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
              <Button type="submit" className="w-full" disabled={isSubmitting}>
                Sign in
              </Button>
            </form>
          </CardContent>
        </Card>
      </main>
    </div>
  );
}
