-- +goose Up
-- audit_log is the append-only Audit Log (ADR-0008). Every row is a
-- self-contained snapshot with no foreign keys, so history survives deletion
-- of what it describes. Each row belongs to exactly one scope: Instance,
-- Organization or Project.
--
-- The table is partitioned by RANGE on occurred_at (UTC month). Partition
-- children are created and dropped at runtime by the server role that owns
-- this parent, not by migrations; this migration creates only the partitioned
-- parent. The primary key includes the partition key, an exception to
-- ADR-0006's single-column keys. Only the owner can add and drop partitions
-- (ADR-0010), so migrate must leave ownership with the server's role.
--
-- repeat_count is the number of occurrences represented by THIS row, so
-- SUM(repeat_count) over a scope is the exact number of occurrences. An
-- immediate row has repeat_count 1 and collapsed_minute NULL. A summary row
-- has outcome = 'failure' (successful actions are never collapsed),
-- collapsed_minute = occurred_at = the UTC minute being collapsed (so it lands
-- in the same month partition as the failures it summarizes) and repeat_count
-- = the repeats beyond the first (total - 1, >= 1). If the first occurrence
-- could not be written immediately (a transient database failure), the summary
-- row covers every occurrence in that minute instead (repeat_count = total,
-- >= 1). audit_log_repeat_check enforces all of this.
--
-- payload holds event-specific fields as a JSON object written only from each
-- event type's fixed Go struct (internal/audit). Indexes stay minimal until the
-- Audit Log read API arrives in milestone 6: partition pruning uses the
-- partition bounds, and audit_log_occurred_at_idx serves time-ordered reads.
CREATE TABLE audit_log (
    id uuid NOT NULL,
    occurred_at timestamptz NOT NULL,
    event_type text NOT NULL CHECK (event_type ~ '^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$'),
    outcome text NOT NULL CHECK (outcome IN ('success', 'failure')),
    scope text NOT NULL CHECK (scope IN ('instance', 'organization', 'project')),
    organization_id uuid,
    project_id uuid,
    request_id text,
    actor_kind text NOT NULL CHECK (actor_kind IN ('user', 'machine_identity', 'server_operator', 'system', 'unauthenticated')),
    actor_id uuid,
    actor_name text,
    target_id uuid,
    target_name text,
    environment_name text,
    folder_path text,
    client_ip inet,
    user_agent text,
    credential_type text CHECK (credential_type IS NULL OR credential_type IN ('web_session', 'cli_session', 'access_token')),
    repeat_count integer NOT NULL DEFAULT 1 CHECK (repeat_count >= 1),
    collapsed_minute timestamptz,
    payload jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(payload) = 'object'),
    PRIMARY KEY (id, occurred_at),
    CONSTRAINT audit_log_single_scope_check CHECK (
        (scope = 'instance' AND organization_id IS NULL AND project_id IS NULL)
        OR (scope = 'organization' AND organization_id IS NOT NULL AND project_id IS NULL)
        OR (scope = 'project' AND organization_id IS NOT NULL AND project_id IS NOT NULL)
    ),
    CONSTRAINT audit_log_repeat_check CHECK (
        (collapsed_minute IS NULL AND repeat_count = 1)
        OR (
            collapsed_minute IS NOT NULL
            AND outcome = 'failure'
            AND occurred_at = collapsed_minute
            AND repeat_count >= 1
        )
    ),
    CONSTRAINT audit_log_actor_identity_check CHECK (
        (actor_kind IN ('user', 'machine_identity') AND actor_id IS NOT NULL AND actor_name IS NOT NULL AND actor_name <> '')
        OR (actor_kind IN ('server_operator', 'system', 'unauthenticated') AND actor_id IS NULL AND actor_name IS NULL)
    )
) PARTITION BY RANGE (occurred_at);

CREATE INDEX audit_log_occurred_at_idx ON audit_log (occurred_at);

INSERT INTO schema_release (version, migration, minimum_release) VALUES
    (5, '00005_audit_log', '0.1.0');
