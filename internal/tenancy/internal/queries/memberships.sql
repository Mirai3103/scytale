-- name: InsertOrganizationMembership :exec
INSERT INTO organization_memberships (id, organization_id, user_id)
VALUES ($1, $2, $3);

-- name: InsertOrganizationMembershipRole :exec
INSERT INTO organization_membership_roles (organization_id, membership_id, role_id)
VALUES ($1, $2, $3);
