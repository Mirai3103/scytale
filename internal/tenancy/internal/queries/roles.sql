-- name: InsertOrganizationRole :exec
INSERT INTO organization_roles (id, organization_id, slug, name, built_in)
VALUES ($1, $2, $3, $4, $5);

-- name: GetOrganizationRoleBySlug :one
SELECT id
FROM organization_roles
WHERE organization_id = $1 AND lower(slug) = lower(sqlc.arg(slug)::text);
