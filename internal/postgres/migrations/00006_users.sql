-- +goose Up
-- Users are Instance-wide. email is stored normalized (trimmed and
-- lowercased); the unique index on lower(email) enforces uniqueness across the
-- Instance. is_instance_admin marks Users who may manage Instance settings and
-- Organizations. password_hash holds an Argon2id PHC string; the CHECK pins
-- the scheme and version but not the cost parameters, so a later login can
-- rehash with increased parameters without a schema change. No triggers
-- (ADR-0006).
CREATE TABLE users (
    id uuid PRIMARY KEY,
    email text NOT NULL CHECK (
        email <> ''
        AND email = lower(email)
        AND email = btrim(email)
        AND email !~ '[[:space:][:cntrl:]]'
        AND email ~ '^[^@]+@[^@]+$'
    ),
    name text NOT NULL CHECK (
        char_length(name) BETWEEN 1 AND 64
        AND name !~ '[[:cntrl:]]'
        -- btrim strips ASCII space only; Go validation rejects every
        -- Unicode-space-only name before it reaches this CHECK.
        AND btrim(name) <> ''
    ),
    password_hash text NOT NULL CHECK (password_hash LIKE '$argon2id$v=%'),
    is_instance_admin boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX users_email_unique ON users (lower(email));

INSERT INTO schema_release (version, migration, minimum_release) VALUES
    (6, '00006_users', '0.1.0');
