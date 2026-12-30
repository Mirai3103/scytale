---
status: accepted
---

# Server-Side Envelope Encryption with 2-Tier Key Hierarchy

Scytale v1 uses server-side envelope encryption with a 2-tier key hierarchy — an externally supplied **Root Key** wrapping per-**Project DEKs** (plus a **System DEK** for non-project platform credentials) — built on Go standard library FIPS-aligned primitives (`HKDF-SHA256` per-ciphertext subkeys + `AES-256-GCM` with random nonces) inside a self-describing versioned ciphertext envelope. This protects against database exfiltration, stolen backups, and DB-level ciphertext tampering while cleanly supporting Machine Identities, server-side `${...}` secret references, RBAC value masking (`describeSecret` without `readValue`), Point-in-Time commits/rollbacks, and a low-friction CLI.

## Considered Options

- **Client-side E2EE (zero-knowledge)**: Protects plaintext against a compromised application server, but breaks or severely complicates non-human Machine Identities, server-side secret reference expansion, RBAC value masking, and browser/CLI key recovery.
- **3-tier hierarchy (`Root Key → Org KEK → Project DEK`) or coarser `Org DEK`**: A 3-tier hierarchy adds an extra unwrap hop and KEK rotation lifecycle without v1 per-org BYOK KMS; a per-org DEK weakens cryptographic isolation between projects (e.g., sandbox vs production). Each wrapped DEK still records a `kek_id` / provider reference so per-org BYOK KMS can be added post-v1 without re-encrypting secret rows.
- **`XChaCha20-Poly1305` or plain `AES-256-GCM` without HKDF**: `XChaCha20-Poly1305` sits outside Go stdlib and FIPS 140-3; direct `AES-256-GCM` under a DEK imposes a `2^32` random-nonce ceiling. Deriving a one-time 256-bit subkey per encryption via stdlib `crypto/hkdf` (32-byte random salt) + `cipher.NewGCMWithRandomNonce` stays 100% stdlib/FIPS-aligned while removing nonce wear-out limits.
- **Deterministic HMAC blind indexing on secret values**: Rejected for v1 because it leaks value equality across rows in PostgreSQL and requires separate key management and redaction scrubbing.

## Consequences

- **Trust boundary**: A compromised running application host with access to the Root Key is outside v1's cryptographic boundary and is mitigated operationally (host isolation, RBAC, audit logs, and a future external KMS behind the `KeyWrapper` interface).
- **Field confidentiality**: Secret values (live, historical versions, personal overrides), `secret_comment`, custom secret metadata values (unconditionally), and non-vault platform DB credentials are encrypted at rest. Structural identifiers (Org/Project/Environment/Folder names and paths, `secret_key`, tags, custom metadata keys, operational metadata) stay plaintext for SQL uniqueness, RBAC evaluation, reference resolution, and UI listing.
- **AAD & write semantics**: Secret ciphertexts bind length-prefixed `(envelope_header, purpose, org_id, project_id, environment_id, folder_id, secret_id, secret_key, version, field)` (plus `user_id` for personal overrides) into AAD; wrapped DEKs bind `(purpose, [org_id, project_id,] dek_version)`. Moving or renaming a secret via the API must write a re-encrypted version under the new location/key AAD (historical versions keep their recorded location/key; folder renames keep `folder_id` unchanged and require no re-encryption).
- **No `uniqueWithinScope` duplicate-value rule in v1**: Without blind indexes, duplicate-value detection across secrets is deferred post-v1.
- **Self-hosted operations**: The server fails closed if no valid raw 256-bit Root Key is supplied via `SCYTALE_ROOT_KEY` or `SCYTALE_ROOT_KEY_FILE` (never auto-generated). Root-key rotation runs zero-downtime via a keyring (`SCYTALE_ROOT_KEYS_PREVIOUS` matched by deterministic `local:<16-hex>` `kek_id`) and an idempotent `rotate-root-key` re-wrap command; Project DEK rotation runs on-demand via resumable batched CLI re-encryption; hard-deleting a project or org crypto-shreds its DEK row(s) in the same transaction and evicts the short-TTL in-memory DEK cache.
