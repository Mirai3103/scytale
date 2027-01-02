-- name: InsertOrganization :exec
INSERT INTO organizations (id, slug, name)
VALUES ($1, $2, $3);

-- name: ListUserOrganizations :many
SELECT o.id, o.slug, o.name
FROM organizations o
JOIN organization_memberships m ON m.organization_id = o.id
WHERE m.user_id = $1
ORDER BY o.slug, o.id;

-- name: GetUserOrganization :one
SELECT o.id, o.slug, o.name
FROM organizations o
JOIN organization_memberships m ON m.organization_id = o.id
WHERE o.id = $1 AND m.user_id = $2;
