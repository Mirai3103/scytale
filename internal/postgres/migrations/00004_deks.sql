-- +goose Up
-- deks stores every Data Encryption Key wrapped by a Root Key. kek_id names
-- the Root Key that wrapped the row (ADR-0001), so Root Key rotation re-wraps
-- rows without changing ciphertexts or stored data. The System DEK is the
-- single row with purpose 'system'; the partial unique index keeps that
-- singleton even if startup locking regresses.
--
-- id is a UUIDv7 generated in Go. dek_version is the version carried in the
-- wrapped envelope header and starts at 1 for each DEK. wrapped_dek is a v1
-- envelope (internal/keyring): at least the 49-byte header plus the 16-byte
-- GCM tag. purpose is 'system' for the System DEK; later milestones add
-- project purposes and their scope columns. kek_id is a provider-prefixed key
-- identifier, e.g. local:<16 hex> for a Root Key fingerprint; the check allows
-- external KMS provider prefixes without a schema migration. No triggers
-- (ADR-0006).
CREATE TABLE deks (
    id uuid PRIMARY KEY,
    purpose text NOT NULL CHECK (purpose <> ''),
    kek_id text NOT NULL CHECK (kek_id ~ '^[a-z][a-z0-9_-]*:.+$'),
    dek_version bigint NOT NULL CHECK (dek_version > 0 AND dek_version <= 4294967295),
    wrapped_dek bytea NOT NULL CHECK (octet_length(wrapped_dek) >= 65),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX deks_system_unique ON deks (purpose) WHERE purpose = 'system';

INSERT INTO schema_release (version, migration, minimum_release) VALUES
    (4, '00004_deks', '0.1.0');
