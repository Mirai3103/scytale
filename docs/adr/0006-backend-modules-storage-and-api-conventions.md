---
status: accepted
---

# Domain-Module Backend, sqlc on PostgreSQL, and Code-First REST API

Scytale v1's Go backend makes six hard-to-reverse structural choices: (1) `internal/` is cut into **domain modules** (`tenancy`, `identity`, `authz`, `vault`, `audit`, `keyring`) that hide their SQL in a nested `internal/` package, rather than into horizontal layers; (2) persistence is native `pgx/v5` with `sqlc`-generated queries and embedded `goose` SQL migrations, with no ORM; (3) the OpenAPI 3.1 document is generated **code-first** from Go types by Huma on the standard library `ServeMux`; (4) every entity has one **UUIDv7** primary key generated in Go; (5) tenant boundaries are enforced in PostgreSQL by **composite foreign keys**, not Row-Level Security; and (6) the API separates raw **management** reads from **Resolved Secret** reads.

## Considered Options

- **Horizontal layers (`domain/`, `service/`, `storage/`, `http/`)**: Familiar, but each future pillar (PKI, KMS, PAM) would touch every layer, and nothing would stop one pillar from calling another's queries. With `internal/<module>/internal/db`, the Go compiler rejects that import.
- **Spec-first OpenAPI with `oapi-codegen` server stubs**: Lets the contract be reviewed before any code exists, but keeps validation rules and Go types in two places. Code-first keeps one source; committing the generated `openapi.yaml` and failing CI when it is stale keeps contract changes visible in review.
- **ORM or query builder**: Hides the SQL of a mostly fixed-shape workload whose correctness depends on exact locking and constraints. `sqlc` checks the SQL against the same migration files the server runs.
- **ULID, or `bigint` with a separate public ID**: ULID has no native PostgreSQL type, and two identifiers per row invite mix-ups. Database-generated keys do not fit because ADR-0001 binds `secret_id` into the AAD, so the ID must exist before the insert. UUIDv7 reveals creation time, which is acceptable because IDs are never credentials.
- **Row-Level Security**: Adds per-transaction session state, makes mistakes look like empty results, and is awkward for the cross-Project Secret References and Secret Imports that ADR-0003 allows.
- **A single Secret read surface with `expand_references=true` by default**: A client that reads an expanded value and writes it back silently destroys the `${...}` Secret Reference.

## Consequences

- **One-way imports**: `httpapi` depends on modules; `vault` and `identity` depend on `tenancy`, never the reverse; `authz` is a pure evaluator that owns the `Principal` type, runs no SQL, and imports no other module. Organization Invitations and Instance bootstrap therefore live in `identity`. `tenancy` declares a `ProjectProvisioner` interface that `vault` and `keyring` implement, so a new pillar joins Project creation without `tenancy` importing it.
- **Explicit transactions and Principals**: Cross-module writes pass `pgx.Tx` as a parameter, never through `context`. Services, not middleware, authorize, because ADR-0005's checks need loaded paths, Tags, and descendants.
- **Stateless replicas**: Multiple server replicas are supported, so correctness never depends on process memory. This qualifies ADR-0001: deleting a Project evicts its DEK immediately only on the replica that handled the delete, and other replicas may hold it until the cache TTL expires, after the rows it could decrypt are gone. Secret writes read and share-lock the active DEK row in their transaction, so a DEK version cannot be retired while a write is using it.
- **Huma's default errors must be overridden**: Its `ErrorDetail.value` echoes rejected input, which would return Secret values in error bodies. Errors are RFC 9457 with a stable `code` and never include submitted values.
- **Complete reads need a bound**: Resolved Secret reads and per-Folder Secret lists are never paginated, because silently truncated configuration is an outage. A Folder therefore holds at most 1,000 live Secrets.
- **Single origin**: The server binary embeds the built UI, so ADR-0004's `__Host-` cookie and `CrossOriginProtection` need no CORS. Binaries are `scytale-server` and `scytale`; the CLI imports only the generated API client, never a server module.
