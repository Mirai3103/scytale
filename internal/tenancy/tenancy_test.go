package tenancy_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	pool, err := postgres.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)
	svc := audit.New(pool, audit.Options{Now: func() time.Time { return time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC) }})
	if err := svc.EnsurePartitions(ctx); err != nil {
		t.Fatalf("EnsurePartitions() error = %v", err)
	}
	return pool
}

func newService(pool *pgxpool.Pool) (*tenancy.Service, *audit.Service) {
	auditService := audit.New(pool, audit.Options{Now: func() time.Time { return time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC) }})
	return tenancy.New(pool, tenancy.Options{Audit: auditService}), auditService
}

func TestCreateOrganizationCreatesBuiltInRolesAndAuditEvent(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	service, _ := newService(pool)

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	org, err := service.CreateOrganization(ctx, tx, tenancy.CreateOrganizationInput{
		Name:  "Acme Corp",
		Actor: audit.Actor{Kind: audit.ActorServerOperator},
	})
	if err != nil {
		t.Fatalf("CreateOrganization() error = %v", err)
	}
	if _, err := uuid.Parse(org.ID); err != nil {
		t.Fatalf("organization ID = %q, want a UUID", org.ID)
	}
	if org.Slug != "acme-corp" || org.Name != "Acme Corp" {
		t.Fatalf("organization = %+v, want slug acme-corp name Acme Corp", org)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}

	var slug, name string
	if err := pool.QueryRow(ctx, `SELECT slug, name FROM organizations WHERE id = $1`, org.ID).Scan(&slug, &name); err != nil {
		t.Fatalf("read organization: %v", err)
	}
	if slug != "acme-corp" || name != "Acme Corp" {
		t.Errorf("stored organization = %q/%q, want acme-corp/Acme Corp", slug, name)
	}

	rows, err := pool.Query(ctx, `SELECT slug, name, built_in FROM organization_roles WHERE organization_id = $1 ORDER BY slug`, org.ID)
	if err != nil {
		t.Fatalf("read organization roles: %v", err)
	}
	defer rows.Close()
	roles := map[string]struct {
		name    string
		builtIn bool
	}{}
	for rows.Next() {
		var roleSlug, roleName string
		var builtIn bool
		if err := rows.Scan(&roleSlug, &roleName, &builtIn); err != nil {
			t.Fatalf("scan role: %v", err)
		}
		roles[roleSlug] = struct {
			name    string
			builtIn bool
		}{roleName, builtIn}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate roles: %v", err)
	}
	for _, want := range []string{tenancy.RoleAdmin, tenancy.RoleMember, tenancy.RoleNoAccess} {
		role, ok := roles[want]
		if !ok {
			t.Errorf("built-in role %q was not created; roles = %v", want, roles)
		} else if !role.builtIn || role.name == "" {
			t.Errorf("role %q = %+v, want a named built-in role", want, role)
		}
	}

	events := testaudit.Rows(t, pool)
	if len(events) != 1 {
		t.Fatalf("audit rows = %d, want 1 organization.created", len(events))
	}
	event := events[0]
	if event.EventType != string(audit.TypeOrganizationCreated) || event.Outcome != "success" || event.Scope != "instance" {
		t.Errorf("event = %s/%s/%s, want organization.created/success/instance", event.EventType, event.Outcome, event.Scope)
	}
	if event.ActorKind != "server_operator" || event.ActorID != "" || event.ActorName != "" {
		t.Errorf("actor = %s/%s/%s, want a bare server_operator", event.ActorKind, event.ActorID, event.ActorName)
	}
	if event.TargetID != org.ID || event.TargetName != "Acme Corp" {
		t.Errorf("target = %q/%q, want the new organization", event.TargetID, event.TargetName)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(event.Payload), &payload); err != nil {
		t.Fatalf("decode audit payload %q: %v", event.Payload, err)
	}
	if payload["organization_slug"] != "acme-corp" {
		t.Errorf("payload = %s, want organization_slug acme-corp", event.Payload)
	}
}

func TestCreateOrganizationUsesFallbackSlugWhenNothingValidRemains(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	service, _ := newService(pool)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	org, err := service.CreateOrganization(ctx, tx, tenancy.CreateOrganizationInput{
		Name:  "!!!",
		Actor: audit.Actor{Kind: audit.ActorServerOperator},
	})
	if err != nil {
		t.Fatalf("CreateOrganization() error = %v", err)
	}
	if org.Slug != "organization" {
		t.Fatalf("Slug = %q, want organization", org.Slug)
	}
}

func TestCreateOrganizationRejectsInvalidNames(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	service, _ := newService(pool)
	for _, name := range []string{"", strings.Repeat("a", 65)} {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		_, err = service.CreateOrganization(ctx, tx, tenancy.CreateOrganizationInput{
			Name:  name,
			Actor: audit.Actor{Kind: audit.ActorServerOperator},
		})
		_ = tx.Rollback(ctx)
		if err == nil {
			t.Fatalf("CreateOrganization(name length %d) error = nil, want a name rule error", len(name))
		}
		if !strings.Contains(err.Error(), "1 to 64") {
			t.Errorf("error = %q, want it to name the 1-64 character rule", err)
		}
		if name != "" && strings.Contains(err.Error(), name) {
			t.Errorf("error = %q echoes the rejected name", err)
		}
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM organizations`).Scan(&count); err != nil {
		t.Fatalf("count organizations: %v", err)
	}
	if count != 0 {
		t.Errorf("organizations = %d after rejected names, want 0", count)
	}
}

func createTestOrganization(t *testing.T, ctx context.Context, pool *pgxpool.Pool, service *tenancy.Service) tenancy.Organization {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	org, err := service.CreateOrganization(ctx, tx, tenancy.CreateOrganizationInput{
		Name:  "Acme Corp",
		Actor: audit.Actor{Kind: audit.ActorServerOperator},
	})
	if err != nil {
		t.Fatalf("CreateOrganization() error = %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit organization: %v", err)
	}
	return org
}

func insertTestUser(t *testing.T, ctx context.Context, pool *pgxpool.Pool) string {
	t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("NewV7: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO users (id, email, name, password_hash, is_instance_admin)
		VALUES ($1, 'ada@example.com', 'Ada', '$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$aGFzaA', true)`, id.String()); err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	return id.String()
}

func TestAddMemberAssignsSeveralRolesToAMembership(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	service, _ := newService(pool)
	org := createTestOrganization(t, ctx, pool, service)
	userID := insertTestUser(t, ctx, pool)

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	membershipID, err := service.AddMember(ctx, tx, tenancy.AddMemberInput{
		OrganizationID: org.ID,
		UserID:         userID,
		RoleSlugs:      []string{tenancy.RoleAdmin, tenancy.RoleMember},
	})
	if err != nil {
		t.Fatalf("AddMember() error = %v", err)
	}
	if _, err := uuid.Parse(membershipID); err != nil {
		t.Fatalf("membership ID = %q, want a UUID", membershipID)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}

	var membershipCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM organization_memberships WHERE id = $1 AND organization_id = $2 AND user_id = $3`,
		membershipID, org.ID, userID).Scan(&membershipCount); err != nil {
		t.Fatalf("read membership: %v", err)
	}
	if membershipCount != 1 {
		t.Fatalf("membership rows = %d, want 1", membershipCount)
	}
	rows, err := pool.Query(ctx, `
		SELECT r.slug
		FROM organization_membership_roles mr
		JOIN organization_roles r ON r.organization_id = mr.organization_id AND r.id = mr.role_id
		WHERE mr.membership_id = $1
		ORDER BY r.slug`, membershipID)
	if err != nil {
		t.Fatalf("read membership roles: %v", err)
	}
	defer rows.Close()
	var slugs []string
	for rows.Next() {
		var slug string
		if err := rows.Scan(&slug); err != nil {
			t.Fatalf("scan role slug: %v", err)
		}
		slugs = append(slugs, slug)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate role slugs: %v", err)
	}
	if len(slugs) != 2 || slugs[0] != tenancy.RoleAdmin || slugs[1] != tenancy.RoleMember {
		t.Fatalf("membership roles = %v, want [admin member]", slugs)
	}
}

func TestAddMemberRejectsMissingOrUnknownRoles(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	service, _ := newService(pool)
	org := createTestOrganization(t, ctx, pool, service)
	userID := insertTestUser(t, ctx, pool)

	cases := []struct {
		name  string
		roles []string
		want  error
	}{
		{name: "no roles", roles: nil, want: tenancy.ErrMembershipRolesRequired},
		{name: "unknown role", roles: []string{"does-not-exist"}, want: tenancy.ErrRoleNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = service.AddMember(ctx, tx, tenancy.AddMemberInput{
				OrganizationID: org.ID,
				UserID:         userID,
				RoleSlugs:      tc.roles,
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("AddMember() error = %v, want %v", err, tc.want)
			}
		})
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM organization_memberships`).Scan(&count); err != nil {
		t.Fatalf("count memberships: %v", err)
	}
	if count != 0 {
		t.Errorf("memberships = %d after rejected adds, want 0", count)
	}
}

func foreignKeys(t *testing.T, ctx context.Context, pool *pgxpool.Pool, table string) []struct {
	name, ref     string
	cols, refCols []string
} {
	t.Helper()
	rows, err := pool.Query(ctx, `
		SELECT con.conname,
		       ARRAY(
		           SELECT a.attname
		           FROM unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
		           JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
		           ORDER BY k.ord
		       ),
		       ref.relname,
		       ARRAY(
		           SELECT a.attname
		           FROM unnest(con.confkey) WITH ORDINALITY AS k(attnum, ord)
		           JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = k.attnum
		           ORDER BY k.ord
		       )
		FROM pg_constraint con
		JOIN pg_class rel ON rel.oid = con.conrelid
		JOIN pg_class ref ON ref.oid = con.confrelid
		JOIN pg_namespace n ON n.oid = rel.relnamespace
		WHERE con.contype = 'f' AND n.nspname = 'public' AND rel.relname = $1
		ORDER BY con.conname`, table)
	if err != nil {
		t.Fatalf("list foreign keys for %s: %v", table, err)
	}
	defer rows.Close()
	var keys []struct {
		name, ref     string
		cols, refCols []string
	}
	for rows.Next() {
		var key struct {
			name, ref     string
			cols, refCols []string
		}
		if err := rows.Scan(&key.name, &key.cols, &key.ref, &key.refCols); err != nil {
			t.Fatalf("scan foreign key for %s: %v", table, err)
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate foreign keys for %s: %v", table, err)
	}
	return keys
}

func TestEveryTenantOwnedTableHasItsCompositeOrganizationForeignKeys(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)

	rows, err := pool.Query(ctx, `
		SELECT c.relname
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		JOIN pg_attribute a ON a.attrelid = c.oid
		WHERE n.nspname = 'public'
		  AND c.relkind IN ('r', 'p')
		  AND a.attname = 'organization_id'
		  AND a.attnum > 0 AND NOT a.attisdropped AND a.attnotnull
		  AND c.relname <> 'organizations'
		ORDER BY c.relname`)
	if err != nil {
		t.Fatalf("list tenant-owned tables: %v", err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan tenant-owned table: %v", err)
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate tenant-owned tables: %v", err)
	}
	tenantOwned := make(map[string]bool, len(tables))
	for _, table := range tables {
		tenantOwned[table] = true
	}
	for _, want := range []string{"organization_roles", "organization_memberships", "organization_membership_roles"} {
		if !tenantOwned[want] {
			t.Fatalf("tenant-owned tables = %v, want %s among them", tables, want)
		}
	}

	for _, table := range tables {
		keys := foreignKeys(t, ctx, pool, table)
		anchored := false
		for _, key := range keys {
			if key.ref == "organizations" {
				if len(key.cols) == 1 && key.cols[0] == "organization_id" && len(key.refCols) == 1 && key.refCols[0] == "id" {
					anchored = true
				} else {
					t.Errorf("%s foreign key %s references organizations as %v -> %v, want (organization_id) -> (id)", table, key.name, key.cols, key.refCols)
				}
			}
			if !tenantOwned[key.ref] {
				continue
			}
			orgIndex := -1
			for i, col := range key.cols {
				if col == "organization_id" {
					orgIndex = i
					break
				}
			}
			if len(key.cols) < 2 || orgIndex < 0 {
				t.Errorf("%s foreign key %s -> %s is not composite with organization_id (columns %v)", table, key.name, key.ref, key.cols)
				continue
			}
			if key.refCols[orgIndex] != "organization_id" {
				t.Errorf("%s foreign key %s references %s.%s as the tenant column, want organization_id", table, key.name, key.ref, key.refCols[orgIndex])
			}
		}
		if !anchored {
			t.Errorf("%s has no (organization_id) -> organizations(id) foreign key", table)
		}
	}
}

func TestDatabaseRejectsARoleLinkCrossingOrganizations(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	service, _ := newService(pool)
	orgA := createTestOrganization(t, ctx, pool, service)
	orgB, err := func() (tenancy.Organization, error) {
		tx, err := pool.Begin(ctx)
		if err != nil {
			return tenancy.Organization{}, err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		org, err := service.CreateOrganization(ctx, tx, tenancy.CreateOrganizationInput{
			Name:  "Other Org",
			Actor: audit.Actor{Kind: audit.ActorServerOperator},
		})
		if err != nil {
			return tenancy.Organization{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return tenancy.Organization{}, err
		}
		return org, nil
	}()
	if err != nil {
		t.Fatalf("create second organization: %v", err)
	}
	userID := insertTestUser(t, ctx, pool)

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	membershipA, err := service.AddMember(ctx, tx, tenancy.AddMemberInput{
		OrganizationID: orgA.ID,
		UserID:         userID,
		RoleSlugs:      []string{tenancy.RoleAdmin},
	})
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("AddMember(org A) error = %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit membership: %v", err)
	}
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	membershipB, err := service.AddMember(ctx, tx, tenancy.AddMemberInput{
		OrganizationID: orgB.ID,
		UserID:         userID,
		RoleSlugs:      []string{tenancy.RoleAdmin},
	})
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("AddMember(org B) error = %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit second membership: %v", err)
	}

	roleOf := func(orgID, slug string) string {
		t.Helper()
		var id string
		if err := pool.QueryRow(ctx, `SELECT id FROM organization_roles WHERE organization_id = $1 AND slug = $2`, orgID, slug).Scan(&id); err != nil {
			t.Fatalf("read role %s of %s: %v", slug, orgID, err)
		}
		return id
	}
	roleAAdmin := roleOf(orgA.ID, tenancy.RoleAdmin)
	roleAMember := roleOf(orgA.ID, tenancy.RoleMember)
	roleBAdmin := roleOf(orgB.ID, tenancy.RoleAdmin)

	crossOrgLinks := []struct {
		name                 string
		orgID                string
		membershipID, roleID string
	}{
		{name: "membership from another organization", orgID: orgB.ID, membershipID: membershipA, roleID: roleBAdmin},
		{name: "role from another organization", orgID: orgA.ID, membershipID: membershipA, roleID: roleBAdmin},
		{name: "organization neither belongs to", orgID: orgB.ID, membershipID: membershipA, roleID: roleAAdmin},
		{name: "membership of the other org with the first org", orgID: orgA.ID, membershipID: membershipB, roleID: roleAAdmin},
	}
	for _, tc := range crossOrgLinks {
		t.Run(tc.name, func(t *testing.T) {
			_, err := pool.Exec(ctx, `
				INSERT INTO organization_membership_roles (organization_id, membership_id, role_id)
				VALUES ($1, $2, $3)`, tc.orgID, tc.membershipID, tc.roleID)
			if err == nil {
				t.Fatal("cross-organization role link was accepted, want a foreign key rejection")
			}
			var pgErr interface{ SQLState() string }
			if !errors.As(err, &pgErr) || pgErr.SQLState() != "23503" {
				t.Fatalf("error = %v, want foreign_key_violation (23503)", err)
			}
		})
	}

	// The same membership may still hold several roles of its own Organization.
	if _, err := pool.Exec(ctx, `
		INSERT INTO organization_membership_roles (organization_id, membership_id, role_id)
		VALUES ($1, $2, $3)`, orgA.ID, membershipA, roleAMember); err != nil {
		t.Fatalf("adding a second role in the same organization: %v", err)
	}
}
