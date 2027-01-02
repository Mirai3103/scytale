-- +goose Up
-- schema_release records, for every applied migration, the oldest Scytale
-- release whose schema knowledge covers the resulting schema. A server whose
-- build release is older than the newest recorded release refuses to start,
-- so an old binary cannot run against a schema whose columns it may no longer
-- match (ADR-0010). Development builds count as the newest release.
--
-- Each migration records exactly one row here in the same transaction as its
-- schema change. Migrations 1 and 2 predate this table, so this migration
-- backfills their rows together with its own.
--
-- This table is schema bookkeeping keyed by goose migration version, not a
-- tenant-owned entity: it holds no tenant data and no UUIDv7 primary key.
-- minimum_release is MAJOR.MINOR.PATCH text ordered numerically. 0.1.0 is the
-- oldest release that will carry this schema.
CREATE TABLE schema_release (
    version bigint PRIMARY KEY CHECK (version > 0),
    migration text NOT NULL CHECK (migration <> ''),
    minimum_release text NOT NULL CHECK (minimum_release ~ '^[0-9]+\.[0-9]+\.[0-9]+$'),
    recorded_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO schema_release (version, migration, minimum_release) VALUES
    (1, '00001_baseline', '0.1.0'),
    (2, '00002_instance', '0.1.0'),
    (3, '00003_schema_release', '0.1.0');
