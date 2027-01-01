---
status: accepted
---

# Transactional, Append-Only Audit Log in PostgreSQL

Scytale v1 records **Audit Events** in PostgreSQL and makes five choices that are costly to reverse: (1) auditing **fails closed**: a change commits in the same transaction as its Audit Event, and a Secret value is returned only after its read is recorded; (2) every Audit Event belongs to **exactly one scope** (Instance, Organization, or Project) and is a **self-contained snapshot** with no foreign keys; (3) Organization `audit_log:read` **includes all of its Projects' Audit Events**, a narrow exception to ADR-0005's tier isolation; (4) storage is one table **partitioned by month**, with a single Instance-wide retention period set by the host operator; and (5) immutability means **append-only in the application**, not tamper-evident.

## Considered Options

- **Asynchronous, buffered writes**: Faster value reads, but a crash silently loses events. Reading a value already needs PostgreSQL, so failing closed adds one insert and no new dependency.
- **Foreign keys to live rows**: Smaller rows, but ADR-0002's hard deletes would either cascade history away or leave events that no longer say who or what was involved.
- **Keeping Project events visible only inside the Project**: Preserves strict tier isolation, but deleting a Project would hide its whole history, including who deleted it.
- **Retention editable in the UI, or per Organization**: More flexible, but a stolen admin account could shorten retention to erase its tracks, and mixed periods would rule out dropping whole partitions.
- **Hash-chained events**: Detects direct database edits, but forces all writes into one order and proves little unless the hashes are stored outside the database.
- **Optional event classes**: Lets operators reduce volume by switching off events such as permission denials, but anyone able to change the switch could turn auditing off before acting.

## Consequences

- **An audit write failure blocks the action.** Denials and failed logins have no successful action to protect, so they are written separately and a failure goes to the server logs.
- **Only reads that return Secret values are recorded**, one event per request, listing every Secret's ID, key, and version. Metadata reads and views of the Audit Log are not recorded.
- **Cross-Project value reads write one event per Project** whose values were used, sharing a request ID. The source Project's event shows the requesting Project's ID but not its name.
- **Repeated denials and failures are collapsed without updates**: the first is written immediately, and a summary event with the repeat count follows when the minute ends. Counts live in replica memory, so a crash can lose a count but never the first event.
- **Secret material is excluded by construction**: each event type has a fixed Go struct of allowed fields, and request bodies are never logged. Secret changes name the changed fields, never the value, its length, or its hash.
- **Secret keys and Folder paths are visible** to holders of Organization `audit_log:read`, even for Projects they cannot enter. Custom Roles should grant it with that in mind.
- **Deleted Users' names and emails remain** until retention removes the events.
- **After an Organization is deleted**, its events stay until retention removes them and only Instance Admins can read them. For a live Organization, an Instance Admin still needs ADR-0005's audited recovery action.
- **Retention is accurate to the month**: the default is 365 days, and events may outlive it by up to a month. The partition key must be part of the primary key, an exception to ADR-0006's single-column keys.
- **Anyone with direct database write access can alter history.** Operators who need stronger guarantees must copy events elsewhere; Audit Log Streaming is a possible post-v1 addition.
