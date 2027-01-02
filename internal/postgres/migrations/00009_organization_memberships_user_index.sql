-- +goose Up
-- GET /api/v1/organizations lists the Organizations where the Principal holds
-- an Organization Membership, filtering organization_memberships by user_id.
-- The existing unique constraints lead with organization_id, so this
-- forward-only index gives that read a user_id lookup path.
CREATE INDEX organization_memberships_user_id_idx
    ON organization_memberships (user_id, organization_id);

INSERT INTO schema_release (version, migration, minimum_release) VALUES
    (9, '00009_organization_memberships_user_index', '0.1.0');
