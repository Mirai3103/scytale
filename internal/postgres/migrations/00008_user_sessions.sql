-- +goose Up
-- user_sessions are opaque server-tracked User Sessions (ADR-0004). Every
-- session belongs to a User rather than an Organization: User Sessions are
-- Instance-scoped, so the table is a global table in the Organization
-- guardrail. client_type is stored from the start, though milestone 1 only
-- issues web sessions. token_hash is the SHA-256 of the 32 random token bytes:
-- the raw token is never stored and is sent only in the HttpOnly cookie.
-- expires_at fixes the absolute end of the session (created_at plus the
-- configured maximum TTL) and last_seen_at records the last activity the
-- service writes, throttled to at most once every 5 minutes, so idle expiry is
-- checked against the last recorded activity. No triggers (ADR-0006).
CREATE TABLE user_sessions (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    client_type text NOT NULL CHECK (client_type IN ('web', 'cli')),
    created_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CONSTRAINT user_sessions_activity_check CHECK (last_seen_at >= created_at),
    CONSTRAINT user_sessions_expiry_check CHECK (expires_at >= created_at)
);

CREATE INDEX user_sessions_user_id_idx ON user_sessions (user_id);
-- Periodic cleanup scans expires_at for every client type and last_seen_at
-- only for idle web sessions.
CREATE INDEX user_sessions_expires_at_idx ON user_sessions (expires_at);
CREATE INDEX user_sessions_client_type_last_seen_at_idx ON user_sessions (client_type, last_seen_at);

INSERT INTO schema_release (version, migration, minimum_release) VALUES
    (8, '00008_user_sessions', '0.1.0');
