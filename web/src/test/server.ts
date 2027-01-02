import { HttpResponse, http } from "msw";
import { setupServer } from "msw/node";
import type { OrganizationBody } from "../api/generated";
import { currentUser, instanceStatus, organization, problem } from "./fixtures";

const CANONICAL_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const defaultOrganizations = [organization()];

/** MSW handlers for the two Organization reads, including canonical UUID validation. */
export function organizationHandlers(organizations: OrganizationBody[]) {
  return [
    http.get("/api/v1/organizations", () => HttpResponse.json(organizations)),
    http.get("/api/v1/organizations/:organizationId", ({ params }) => {
      const organizationId = typeof params.organizationId === "string" ? params.organizationId : "";
      if (!CANONICAL_UUID.test(organizationId)) {
        return HttpResponse.json(
          problem({
            status: 400,
            code: "bad_request",
            title: "Bad Request",
            detail: "The Organization ID is malformed.",
          }),
          { status: 400 },
        );
      }
      const found = organizations.find((item) => item.id === organizationId);
      if (found) {
        return HttpResponse.json(found);
      }
      return HttpResponse.json(
        problem({
          status: 404,
          code: "not_found",
          title: "Not Found",
          detail: "The Organization was not found.",
        }),
        { status: 404 },
      );
    }),
  ];
}

export const server = setupServer(
  ...organizationHandlers(defaultOrganizations),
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
