import { HttpResponse, http } from "msw";
import { setupServer } from "msw/node";
import { currentUser, instanceStatus, problem } from "./fixtures";

export const server = setupServer(
  http.get("/api/v1/instance/status", () => HttpResponse.json(instanceStatus())),
  http.get("/api/v1/users/me", () => HttpResponse.json(currentUser())),
  http.post("/api/v1/auth/logout", () => new HttpResponse(null, { status: 204 })),
);

/** The default signed-out state: a 401 problem from a protected request. */
export function signedOutResponse() {
  return HttpResponse.json(
    problem({ status: 401, code: "unauthenticated", detail: "Authentication is required." }),
    {
      status: 401,
    },
  );
}
