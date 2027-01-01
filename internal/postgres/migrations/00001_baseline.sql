-- +goose Up
-- Baseline migration. Product tables are added by later milestones; this
-- records a schema version so startup and readiness can verify it.
SELECT 1;
