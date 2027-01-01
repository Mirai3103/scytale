---
status: accepted
---

# Feature-Module SPA, Server-Computed UI Permissions, and On-Demand Secret Values

Scytale v1's web UI is a client-only React SPA in `web/`, organized by feature. It makes five choices that are costly to reverse: (1) **TanStack Router** with typed search params, because the Secrets Workspace keeps its location in the URL; (2) a **generated API client** (`@hey-api/openapi-ts`) for TanStack Query, built from the committed `openapi.yaml`; (3) shadcn/ui on **Base UI** primitives; (4) **server-computed `allowed_actions`** on Secrets and Folders instead of a permission evaluator in TypeScript; and (5) **Secret values fetched only on explicit request** and never placed in the query cache or browser storage.

## Considered Options

- **React Router**: More widely known, but typed and validated search params would be ours to build.
- **`openapi-typescript` + `openapi-fetch`**: Smaller runtime, but its current release declares support only for TypeScript 5. `@hey-api/openapi-ts` is pre-1.0, so it is pinned exactly and its output is committed.
- **shadcn/ui on Radix**: More examples exist, but Base UI is what shadcn's own defaults use. The component APIs differ (`render` versus `asChild`), so switching later touches most components.
- **Porting the Permission Rule evaluator to TypeScript**: Needs no extra response field, but duplicates ADR-0005's globs, Tag conditions, and deny-wins logic in a second language where it can drift from the enforcer.
- **Loading values with the Folder's Secret list**: Makes reveal instant, but puts a whole Folder's plaintext in browser memory on every visit and makes audited value reads meaningless as a signal of intent.
- **Slugs for every URL segment**: Readable, but Organization and Project slugs are mutable and Projects are paginated, so each link would need a slug lookup and break on rename.

## Consequences

- **The API gains `allowed_actions`** on Secret and Folder responses, extending ADR-0006's `can_read_value`. It is a display hint; services still authorize every call. Pages without conditional Permissions use ADR-0005's effective-permissions endpoint.
- **URLs carry IDs for Organizations and Projects**, an Environment slug, a Folder path, and a Secret ID. Renaming an Environment or Folder breaks old links to it. Secret keys, values, and search text never appear in URLs.
- **One-time links carry their token in the URL fragment** (`/invite#token=...`), which refines ADR-0004: fragments never reach proxy logs or `Referer` headers. Every producer of these links, including email templates and `scytale-server reset-password`, must use this form.
- **A `401` clears all cached data and redirects to `/login`**, so unsaved edits are lost. Keeping them would leave plaintext on screen after the User Session ended.
- **`localStorage` is an allowlist** (theme, sidebar state, last-used Organization ID) behind one helper, enforced by lint.
- **A strict Content Security Policy** allows no inline scripts, `eval`, or third-party origins, so every asset is bundled and the UI works offline. Inline styles stay allowed because UI libraries inject them.
