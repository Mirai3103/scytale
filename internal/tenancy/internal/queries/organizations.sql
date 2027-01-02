-- name: InsertOrganization :exec
INSERT INTO organizations (id, slug, name)
VALUES ($1, $2, $3);

-- name: GetOrganizationRoleBySlug :one
SELECT id
FROM organization_roles
WHERE organization_id = $1 AND slug = $2;
