---
status: accepted
---

# Core Secrets Vault Semantics

Scytale v1 makes five deliberate clean-room behavioral departures from Infisical's secrets vault: (1) an explicit path/colon **Secret Reference** syntax (`${KEY}`, `${/folder:KEY}`, `${env:/folder:KEY}`, `${@project/env:/folder:KEY}`) with `$${...}` literal escaping and declarative storage backed by a write-extracted plaintext reference index instead of silent cross-secret rewriting, (2) strict top-to-bottom **Secret Import** priority (**Local > `position 1` > `position 2` > ...**) with write-time transitive cycle rejection, (3) **per-Secret Version History** with retained deleted-Secret history instead of dual Folder-level Point-in-Time (PIT) commit/checkpoint trees in v1, (4) same-Organization cross-Project **Secret References** and **Secret Imports** authorized directly through the calling **Principal**'s own RBAC in the source Project instead of a separate `ProjectFolderGrant` entity, and (5) unversioned **Personal Overrides** with verbatim Secret values and Kubernetes-compatible keys (`[A-Za-z0-9_.-]+`).

## Considered Options

- **Infisical-style dot-separated references (`${env.folder.KEY}`) and automatic reference rewriting**: Always forces naming the Environment slug even for same-Environment cross-Folder references, conflicts with `.` in Secret keys (such as `spring.datasource.url`), and cannot rewrite references under ADR-0001's encrypted values without silently mutating and re-encrypting Secrets across Folders or Environments where the renaming Principal may lack write permission.
- **Bottom-most-wins Secret Import precedence (highest `position` beats `position 1`)**: Mirrors sequential `.env` overrides, but creates a non-monotonic priority order alongside Local Secrets (`Local > Import N > ... > Import 1`) that frequently surprises operators reading an ordered list top-to-bottom.
- **Git-like Folder PIT commits, deep `/**` tree checkpoints, and surgical revert in v1**: Adds a second parallel history subsystem (commit logs, periodic folder/tree checkpoints, subfolder recreation conflict handling) on top of per-Secret versions; retaining deleted-Secret version history under each Folder covers individual accidental edits and deletions while keeping Folder PIT commits cleanly additive post-v1.
- **Explicit `ProjectFolderGrant` for cross-Project sharing**: Lets target-Project Principals read a granted source Folder without source-Project membership, but introduces a second authorization system, grant-revocation ghost states, and non-recursive cross-Project reference cutoffs. Because Machine Identities are strictly Organization-owned and can hold Project Memberships in multiple Projects (ADR-0002), evaluating the caller's own source-Project RBAC keeps one uniform authorization model and safely enables recursive cross-Project reference expansion.
- **Silent whitespace trimming on values, versioned Personal Overrides, custom secret metadata, and Static Secret Validation Rules**: Silent trimming risks corrupting values with intentional leading/trailing whitespace; versioning ephemeral per-User overrides and adding custom metadata/validation rules expand schema and UI surface before core vault semantics settle.

## Consequences

- **Persisted reference syntax and import order are compatibility-sensitive**: Path/colon `${...}` expressions live inside encrypted Secret values and `position` determines runtime collision winners, so both semantics are locked before v1 ships.
- **Read-time expansion and security boundaries**: Unauthorized Secret Reference targets check scope RBAC before key existence and fail closed (`403`); cycles and depth/budget limits (`100` refs/value, depth `10`, `1,000` evaluations, `10 MiB`) fail explicitly (`422`); missing targets stay literal `${...}` by default with opt-in `strict_references=true` (`422`). Expanding `${...}` inside a User's Personal Override still enforces `read_value` on every referenced target, preventing exfiltration by Users who hold only `describe` on shared Secrets.
- **Plaintext reference index without secret leakage**: Because Secret values are encrypted at rest (ADR-0001), write paths extract only target reference pointers into a plaintext index to power read-only "Referenced by" warnings on rename or delete without decrypting unrelated Secrets.
- **Recoverable deletes without soft-delete limbo**: Deleting a live Secret immediately frees its `key` and cascades its Personal Overrides while retaining its immutable Secret Versions under its Folder until explicitly purged or until the Folder/Environment/Project is hard-deleted (preserving immediate ADR-0001 crypto-shredding on Project/Organization delete).
- **Clean additive path post-v1**: Folder PIT commits, `ProjectFolderGrant`, encrypted custom secret metadata, Static Secret Validation Rules, and YAML/CSV/template import-export formats can all be layered on without breaking v1 stored ciphertexts or semantics.

## Addendum: Literal `${...}` in `.env` Import

A single-quoted `.env` value is literal, but storing `'${X}'` verbatim would turn it into a live **Secret Reference** on the next read. `.env` import therefore writes every `${` inside a single-quoted value as `$${`. Double-quoted and unquoted values are stored unchanged, so `${X}` there remains a Secret Reference.

- **Expansion is a single pass**: The resolver turns `$${X}` into the text `${X}` and never scans its own output again. A literal stays literal when read directly or through another Secret that references it.
- **Only raw exports round-trip**: Exporting with references resolved emits the plain text `${X}` in double quotes, and importing that file again would create a Secret Reference. Exporting raw values keeps `$${X}`.
