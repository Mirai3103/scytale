-- +goose Up
-- Organizations are the isolation boundary within the Instance. slug is unique
-- across the Instance and derived from the name at creation.
-- organization_roles are Organization-scoped Roles; built-in Roles are seeded
-- with every Organization and are immutable. organization_memberships bind a
-- User to an Organization, and a Membership can hold several Roles through
-- organization_membership_roles. Every Organization-owned table carries
-- organization_id; the Role link uses composite foreign keys that include
-- organization_id so the database rejects a link that crosses Organizations.
-- No triggers (ADR-0006).
CREATE TABLE organizations (
    id uuid PRIMARY KEY,
    slug text NOT NULL CHECK (
        slug = lower(slug)
        AND char_length(slug) BETWEEN 2 AND 64
        AND slug ~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])$'
        AND slug !~ '--'
    ),
    name text NOT NULL CHECK (
        char_length(name) BETWEEN 1 AND 64
        AND name !~ '[[:cntrl:]]'
        -- btrim strips ASCII space only; Go validation rejects every
        -- Unicode-space-only name before it reaches this CHECK.
        AND btrim(name) <> ''
    ),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX organizations_slug_unique ON organizations (lower(slug));

CREATE TABLE organization_roles (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    slug text NOT NULL CHECK (
        slug = lower(slug)
        AND char_length(slug) BETWEEN 1 AND 64
        AND slug ~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])?$'
        AND slug !~ '--'
    ),
    name text NOT NULL CHECK (
        char_length(name) BETWEEN 1 AND 64
        AND name !~ '[[:cntrl:]]'
        -- btrim strips ASCII space only; Go validation rejects every
        -- Unicode-space-only name before it reaches this CHECK.
        AND btrim(name) <> ''
    ),
    built_in boolean NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT organization_roles_org_id_unique UNIQUE (organization_id, id)
);

CREATE UNIQUE INDEX organization_roles_slug_unique ON organization_roles (organization_id, lower(slug));

CREATE TABLE organization_memberships (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT organization_memberships_org_id_unique UNIQUE (organization_id, id),
    CONSTRAINT organization_memberships_org_user_unique UNIQUE (organization_id, user_id)
);

CREATE TABLE organization_membership_roles (
    organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    membership_id uuid NOT NULL,
    role_id uuid NOT NULL,
    CONSTRAINT organization_membership_roles_pkey PRIMARY KEY (organization_id, membership_id, role_id),
    CONSTRAINT organization_membership_roles_membership_fkey FOREIGN KEY (organization_id, membership_id)
        REFERENCES organization_memberships (organization_id, id) ON DELETE CASCADE,
    CONSTRAINT organization_membership_roles_role_fkey FOREIGN KEY (organization_id, role_id)
        REFERENCES organization_roles (organization_id, id) ON DELETE CASCADE
);

INSERT INTO schema_release (version, migration, minimum_release) VALUES
    (7, '00007_tenancy', '0.1.0');
