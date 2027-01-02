import { HttpResponse, http } from "msw";
import { setupServer } from "msw/node";
import { instanceStatus } from "./fixtures";

export const server = setupServer(
  http.get("/api/v1/instance/status", () => HttpResponse.json(instanceStatus())),
);
