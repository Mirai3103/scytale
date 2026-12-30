---
status: accepted
---

# Core Domain Boundaries and Hard-Delete Lifecycle

Scytale v1 establishes four deliberate structural boundaries that depart from Infisical's legacy model: (1) hard delete with explicit `delete_protection` guards instead of 14-day soft-delete limbo on Projects and Environments, (2) distinct **Secret** (always shared) and **Personal Override** child entities instead of a single `type`-flagged secrets table, (3) an explicit materialized immutable root **Folder** (`/`) per Environment instead of nullable `folder_id` paths, and (4) strictly **Organization-owned Machine Identities** in v1 instead of a dual Organization-owned and Project-owned split.

## Considered Options

- **14-day soft-delete grace period for Projects and Environments**: Offers self-service undo via a trash/restore flow, but requires `deleted_at IS NULL` predicates across every query, slug reservation during limbo, restore edge-case handling, background purge workers, and delayed crypto-shredding of Project DEKs. Hard delete paired with opt-in `delete_protection` (propagating upward to block parent Organization deletion) gives immediate ADR-0001 crypto-shredding, immediate slug reuse, and a much smaller operational surface in v1.
- **Single `secrets` entity with `type: shared | personal`**: Reproduces Infisical's special-case guards everywhere (rename prohibitions, PIT commit exclusions, orphan-prevention rules, and separate uniqueness rules). Separating **Secret** (always shared, unique per Folder) from **Personal Override** (child of `(Secret, User)`, strictly cascading on Secret or membership deletion) encodes the invariants directly in the domain model and aligns with ADR-0001's `user_id` AAD binding.
- **Virtual root folder (`folder_id = NULL`)**: Avoids provisioning a root row on Environment creation, but forces nullable `folder_id` handling across SQL uniqueness constraints, Secret Imports, and ADR-0001 AAD serialization. Materializing an immutable root **Folder** (`/`) atomically with every Environment makes Folder handling uniform throughout the codebase.
- **Dual Organization-owned and Project-owned Machine Identities**: Lets a Project Admin with zero Organization permissions self-service create a single-project identity, but introduces two ownership lifecycles, two management APIs/UIs, and permanent single-project lock-in. Keeping Machine Identities strictly Organization-owned in v1 preserves one clean lifecycle while allowing Organization RBAC to delegate identity creation; Project-owned identities remain an additive post-v1 option.

## Consequences

- **Immediate crypto-shredding and clean cascades**: Hard-deleting a Project or Organization transactionally deletes its wrapped Project DEK(s), evicts the in-memory DEK cache, and immediately frees slugs; accidental deletion of critical Organizations, Projects, or Machine Identities is prevented by `delete_protection` (which blocks deleting a parent Organization if any child Project or Machine Identity is protected).
- **Same-Environment Folder moves only in v1**: Keeping Folder moves within a single Environment updates only `parent_folder_id`, leaving `environment_id` and `folder_id` unchanged so zero secret re-encryption is required under ADR-0001; cross-Environment Folder subtree moves are deferred post-v1.
- **Immutable Folder ID binding for Secret Imports**: Secret Imports bind to `(destination_folder_id, source_folder_id)` rather than path strings, so same-Environment Folder renames/moves never break imports, and deleting a source Folder/Environment/Project cleanly cascade-deletes incoming Secret Imports without cross-project lock-in.
- **Human-only last-admin retention at Instance and Organization levels**: Prevents lockout while allowing Projects to temporarily have zero Project Admins (avoiding offboarding deadlocks when removing a User from an Organization cascades their Project Memberships), relying on auditable Organization Admin break-glass recovery.
