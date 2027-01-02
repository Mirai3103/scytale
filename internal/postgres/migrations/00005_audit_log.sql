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
-- repeat_count is the number of identical failures the row stands for. A
-- failure is written immediately with repeat_count 1; the summary written when
-- the minute ends carries the total count (>= 2).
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
    payload jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(payload) = 'object'),
    PRIMARY KEY (id, occurred_at),
    CONSTRAINT audit_log_single_scope_check CHECK (
        (scope = 'instance' AND organization_id IS NULL AND project_id IS NULL)
        OR (scope = 'organization' AND organization_id IS NOT NULL AND project_id IS NULL)
        OR (scope = 'project' AND organization_id IS NOT NULL AND project_id IS NOT NULL)
    ),
    CONSTRAINT audit_log_actor_identity_check CHECK (
        (actor_kind IN ('user', 'machine_identity') AND actor_id IS NOT NULL AND actor_name IS NOT NULL)
        OR (actor_kind IN ('server_operator', 'system', 'unauthenticated') AND actor_id IS NULL)
    )
) PARTITION BY RANGE (occurred_at);

CREATE INDEX audit_log_occurred_at_idx ON audit_log (occurred_at);

INSERT INTO schema_release (version, migration, minimum_release) VALUES
    (5, '00005_audit_log', '0.1.0');
