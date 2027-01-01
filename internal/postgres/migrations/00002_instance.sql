-- +goose Up
-- Instance state is a single row. initialized_at stays NULL until bootstrap
-- claims the Instance. The CHECK pins the row to the UUIDv7 generated in Go
-- so that no second Instance row can exist.
CREATE TABLE instance (
    id uuid PRIMARY KEY CHECK (id = '01a2d07d-fb59-77ea-bd2b-a650f02bf948'::uuid),
    initialized_at timestamptz
);

INSERT INTO instance (id) VALUES ('01a2d07d-fb59-77ea-bd2b-a650f02bf948');
