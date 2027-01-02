-- name: InsertOrganization :exec
INSERT INTO organizations (id, slug, name)
VALUES ($1, $2, $3);
