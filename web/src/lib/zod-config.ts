import { z } from "zod";

// The strict Content Security Policy forbids eval, so Zod must never compile
// schemas with the Function constructor. This module is imported at app boot
// before any route chunk can create a schema.
z.config({ jitless: true });
