package tenancy_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/authz"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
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

func TestCreateOrganizationMapsSlugConflictToDomainError(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	service, _ := newService(pool)
	createTestOrganization(t, ctx, pool, service)

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = service.CreateOrganization(ctx, tx, tenancy.CreateOrganizationInput{
		Name:  "ACME-corp",
		Actor: audit.Actor{Kind: audit.ActorServerOperator},
	})
	if !errors.Is(err, tenancy.ErrSlugInUse) {
		t.Fatalf("CreateOrganization() error = %v, want ErrSlugInUse", err)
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

func TestValidateOrganizationNameRules(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  error
		text  string
	}{
		{name: "one character", value: "A"},
		{name: "64 characters", value: strings.Repeat("a", 64)},
		{name: "64 multi-byte characters", value: strings.Repeat("é", 64)},
		{name: "65 characters", value: strings.Repeat("a", 65), want: tenancy.ErrInvalidOrganizationName, text: "1 to 64"},
		{name: "empty", value: "", want: tenancy.ErrInvalidOrganizationName, text: "1 to 64"},
		{name: "spaces only", value: "   ", want: tenancy.ErrOrganizationNameBlank, text: "must not be blank"},
		{name: "tab", value: "Acme\tCorp", want: tenancy.ErrOrganizationNameControlCharacter, text: "control characters"},
		{name: "newline", value: "Acme\nCorp", want: tenancy.ErrOrganizationNameControlCharacter, text: "control characters"},
		{name: "NUL", value: "Acme\x00Corp", want: tenancy.ErrOrganizationNameControlCharacter, text: "control characters"},
		{name: "invalid UTF-8", value: "Acme\xff", want: tenancy.ErrOrganizationNameInvalidUTF8, text: "UTF-8"},
		{name: "spaces around text are kept", value: "  Acme  "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tenancy.ValidateOrganizationName(tc.value)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("ValidateOrganizationName() error = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("ValidateOrganizationName() error = %v, want %v", err, tc.want)
			}
			if tc.text != "" && !strings.Contains(err.Error(), tc.text) {
				t.Errorf("error = %q, want it to name %q", err, tc.text)
			}
			if tc.value != "" && strings.Contains(err.Error(), tc.value) {
				t.Errorf("error = %q echoes the rejected name", err)
			}
		})
	}
}

func TestCreateOrganizationRejectsInvalidNames(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	service, _ := newService(pool)
	cases := []struct {
		name  string
		value string
		want  error
		text  string
	}{
		{name: "empty", value: "", want: tenancy.ErrInvalidOrganizationName, text: "1 to 64"},
		{name: "65 characters", value: strings.Repeat("a", 65), want: tenancy.ErrInvalidOrganizationName, text: "1 to 64"},
		{name: "spaces only", value: "   ", want: tenancy.ErrOrganizationNameBlank, text: "must not be blank"},
		{name: "tab", value: "Acme\tCorp", want: tenancy.ErrOrganizationNameControlCharacter, text: "control characters"},
		{name: "NUL", value: "Acme\x00Corp", want: tenancy.ErrOrganizationNameControlCharacter, text: "control characters"},
		{name: "invalid UTF-8", value: "Acme\xff", want: tenancy.ErrOrganizationNameInvalidUTF8, text: "UTF-8"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			_, err = service.CreateOrganization(ctx, tx, tenancy.CreateOrganizationInput{
				Name:  tc.value,
				Actor: audit.Actor{Kind: audit.ActorServerOperator},
			})
			_ = tx.Rollback(ctx)
			if err == nil {
				t.Fatal("CreateOrganization() error = nil, want a name rule error")
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("CreateOrganization() error = %v, want %v", err, tc.want)
			}
			if !strings.Contains(err.Error(), tc.text) {
				t.Errorf("error = %q, want it to name %q", err, tc.text)
			}
			if tc.value != "" && strings.Contains(err.Error(), tc.value) {
				t.Errorf("error = %q echoes the rejected name", err)
			}
		})
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM organizations`).Scan(&count); err != nil {
		t.Fatalf("count organizations: %v", err)
	}
	if count != 0 {
		t.Errorf("organizations = %d after rejected names, want 0", count)
	}
}

func TestOrganizationsSchemaRejectsInvalidNames(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	insert := func(name string) error {
		id, err := uuid.NewV7()
		if err != nil {
			t.Fatalf("NewV7: %v", err)
		}
		_, err = pool.Exec(ctx, `INSERT INTO organizations (id, slug, name) VALUES ($1, $2, $3)`, id.String(), id.String(), name)
		return err
	}
	rejections := []struct {
		name  string
		value string
	}{
		{name: "spaces only", value: "   "},
		{name: "tab", value: "Acme\tCorp"},
		{name: "newline", value: "Acme\nCorp"},
		{name: "DEL", value: "Acme\x7fCorp"},
	}
	for _, tc := range rejections {
		t.Run(tc.name, func(t *testing.T) {
			err := insert(tc.value)
			if err == nil {
				t.Fatal("insert succeeded, want a constraint rejection")
			}
			var sqlState interface{ SQLState() string }
			if !errors.As(err, &sqlState) || sqlState.SQLState() != "23514" {
				t.Fatalf("error = %v, want check_violation (23514)", err)
			}
		})
	}
	if err := insert("  Acme Corp  "); err != nil {
		t.Errorf("insert name with spaces around text error = %v, want nil", err)
	}
}

func createOrganizationNamed(t *testing.T, ctx context.Context, pool *pgxpool.Pool, service *tenancy.Service, name string) tenancy.Organization {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	org, err := service.CreateOrganization(ctx, tx, tenancy.CreateOrganizationInput{
		Name:  name,
		Actor: audit.Actor{Kind: audit.ActorServerOperator},
	})
	if err != nil {
		t.Fatalf("CreateOrganization(%q) error = %v", name, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit organization: %v", err)
	}
	return org
}

func addMembership(t *testing.T, ctx context.Context, pool *pgxpool.Pool, service *tenancy.Service, orgID, userID string, roles ...string) string {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	membershipID, err := service.CreateMembership(ctx, tx, tenancy.CreateMembershipInput{
		OrganizationID: orgID,
		UserID:         userID,
		RoleSlugs:      roles,
	})
	if err != nil {
		t.Fatalf("CreateMembership() error = %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit membership: %v", err)
	}
	return membershipID
}

func userPrincipal(userID string) authz.Principal {
	return authz.Principal{Kind: authz.KindUser, ID: userID}
}

func insertUser(t *testing.T, ctx context.Context, pool *pgxpool.Pool, email, name string, instanceAdmin bool) string {
	t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("NewV7: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO users (id, email, name, password_hash, is_instance_admin)
		VALUES ($1, $2, $3, '$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$aGFzaA', $4)`, id.String(), email, name, instanceAdmin); err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	return id.String()
}

func insertUserWithEmail(t *testing.T, ctx context.Context, pool *pgxpool.Pool, email string) string {
	t.Helper()
	return insertUser(t, ctx, pool, email, "Test User", false)
}

func TestListOrganizationsReturnsOnlyPrincipalMembershipsInSlugOrder(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	service, _ := newService(pool)
	zeta := createOrganizationNamed(t, ctx, pool, service, "Zeta Labs")
	acme := createOrganizationNamed(t, ctx, pool, service, "Acme Corp")
	beta := createOrganizationNamed(t, ctx, pool, service, "Beta Works")
	ada := insertUserWithEmail(t, ctx, pool, "ada@example.com")
	grace := insertUserWithEmail(t, ctx, pool, "grace@example.com")
	addMembership(t, ctx, pool, service, zeta.ID, ada, tenancy.RoleMember)
	addMembership(t, ctx, pool, service, acme.ID, ada, tenancy.RoleAdmin)
	addMembership(t, ctx, pool, service, beta.ID, grace, tenancy.RoleAdmin)

	before := len(testaudit.Rows(t, pool))
	orgs, err := service.ListOrganizations(ctx, userPrincipal(ada))
	if err != nil {
		t.Fatalf("ListOrganizations() error = %v", err)
	}
	if len(orgs) != 2 {
		t.Fatalf("ListOrganizations() = %+v, want 2 Organizations", orgs)
	}
	want := []tenancy.Organization{acme, zeta}
	for i, organization := range orgs {
		if organization != want[i] {
			t.Errorf("organizations[%d] = %+v, want %+v (ordered by slug)", i, organization, want[i])
		}
	}
	if after := len(testaudit.Rows(t, pool)); after != before {
		t.Errorf("audit rows = %d after reads, want unchanged %d", after, before)
	}

	none, err := service.ListOrganizations(ctx, userPrincipal(uuid.NewString()))
	if err != nil {
		t.Fatalf("ListOrganizations(unknown User) error = %v", err)
	}
	if len(none) != 0 {
		t.Errorf("ListOrganizations(unknown User) = %+v, want empty", none)
	}
}

func TestGetOrganizationHidesForeignAndMissingOrganizations(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	service, _ := newService(pool)
	own := createOrganizationNamed(t, ctx, pool, service, "Acme Corp")
	foreign := createOrganizationNamed(t, ctx, pool, service, "Foreign Corp")
	ada := insertUserWithEmail(t, ctx, pool, "ada@example.com")
	grace := insertUserWithEmail(t, ctx, pool, "grace@example.com")
	addMembership(t, ctx, pool, service, own.ID, ada, tenancy.RoleAdmin)
	addMembership(t, ctx, pool, service, foreign.ID, grace, tenancy.RoleAdmin)

	before := len(testaudit.Rows(t, pool))
	got, err := service.GetOrganization(ctx, userPrincipal(ada), own.ID)
	if err != nil {
		t.Fatalf("GetOrganization(own) error = %v", err)
	}
	if got != own {
		t.Errorf("GetOrganization(own) = %+v, want %+v", got, own)
	}

	missingID := uuid.NewString()
	foreignOrg, foreignErr := service.GetOrganization(ctx, userPrincipal(ada), foreign.ID)
	missingOrg, missingErr := service.GetOrganization(ctx, userPrincipal(ada), missingID)
	if !errors.Is(foreignErr, tenancy.ErrOrganizationNotFound) {
		t.Errorf("GetOrganization(foreign) error = %v, want ErrOrganizationNotFound", foreignErr)
	}
	if !errors.Is(missingErr, tenancy.ErrOrganizationNotFound) {
		t.Errorf("GetOrganization(missing) error = %v, want ErrOrganizationNotFound", missingErr)
	}
	if foreignErr.Error() != missingErr.Error() {
		t.Errorf("foreign error = %q, missing error = %q, want the same message", foreignErr.Error(), missingErr.Error())
	}
	if foreignOrg != (tenancy.Organization{}) || missingOrg != (tenancy.Organization{}) {
		t.Errorf("not-found results = %+v / %+v, want zero values", foreignOrg, missingOrg)
	}
	if strings.Contains(foreignErr.Error(), foreign.ID) || strings.Contains(foreignErr.Error(), foreign.Name) {
		t.Errorf("not-found error %q echoes the target Organization", foreignErr.Error())
	}
	if _, err := service.GetOrganization(ctx, userPrincipal(ada), "not-a-uuid"); !errors.Is(err, tenancy.ErrInvalidOrganizationID) {
		t.Errorf("GetOrganization(malformed) error = %v, want ErrInvalidOrganizationID", err)
	} else if strings.Contains(err.Error(), "not-a-uuid") {
		t.Errorf("malformed ID error %q echoes the submitted value", err.Error())
	}

	canonicalID := "0192f3a4-5b6c-7d8e-9f00-112233445566"
	nonCanonical := []string{
		strings.ToUpper(canonicalID),
		strings.ReplaceAll(canonicalID, "-", ""),
		"{" + canonicalID + "}",
		"urn:uuid:" + canonicalID,
	}
	for _, rawID := range nonCanonical {
		got, err := service.GetOrganization(ctx, userPrincipal(ada), rawID)
		if !errors.Is(err, tenancy.ErrInvalidOrganizationID) {
			t.Errorf("GetOrganization(non-canonical %q) error = %v, want ErrInvalidOrganizationID", rawID, err)
		}
		if got != (tenancy.Organization{}) {
			t.Errorf("GetOrganization(non-canonical %q) = %+v, want zero value", rawID, got)
		}
		if err != nil && strings.Contains(err.Error(), rawID) {
			t.Errorf("non-canonical ID error %q echoes the submitted value", err.Error())
		}
	}
	if after := len(testaudit.Rows(t, pool)); after != before {
		t.Errorf("audit rows = %d after reads, want unchanged %d", after, before)
	}
}

func TestOrganizationReadsFailClosedForUnsupportedPrincipalKinds(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	service, _ := newService(pool)
	ada := insertUserWithEmail(t, ctx, pool, "ada@example.com")
	unsupported := []authz.Principal{
		{},
		{Kind: authz.Kind("actor"), ID: ada},
		{Kind: authz.KindMachineIdentity, ID: uuid.NewString(), OrganizationID: uuid.NewString()},
	}
	for _, principal := range unsupported {
		if _, err := service.ListOrganizations(ctx, principal); !errors.Is(err, tenancy.ErrUnsupportedPrincipal) {
			t.Errorf("ListOrganizations(%+v) error = %v, want ErrUnsupportedPrincipal", principal, err)
		}
		if _, err := service.GetOrganization(ctx, principal, uuid.NewString()); !errors.Is(err, tenancy.ErrUnsupportedPrincipal) {
			t.Errorf("GetOrganization(%+v) error = %v, want ErrUnsupportedPrincipal", principal, err)
		}
	}
}

func createTestOrganization(t *testing.T, ctx context.Context, pool *pgxpool.Pool, service *tenancy.Service) tenancy.Organization {
	t.Helper()
	return createOrganizationNamed(t, ctx, pool, service, "Acme Corp")
}

func insertTestUser(t *testing.T, ctx context.Context, pool *pgxpool.Pool) string {
	t.Helper()
	return insertUser(t, ctx, pool, "ada@example.com", "Ada", true)
}

func TestCreateMembershipAssignsSeveralRoles(t *testing.T) {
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
	membershipID, err := service.CreateMembership(ctx, tx, tenancy.CreateMembershipInput{
		OrganizationID: org.ID,
		UserID:         userID,
		RoleSlugs:      []string{tenancy.RoleAdmin, tenancy.RoleMember},
	})
	if err != nil {
		t.Fatalf("CreateMembership() error = %v", err)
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

func TestCreateMembershipDeduplicatesRoleSlugsIgnoringCase(t *testing.T) {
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
	membershipID, err := service.CreateMembership(ctx, tx, tenancy.CreateMembershipInput{
		OrganizationID: org.ID,
		UserID:         userID,
		RoleSlugs:      []string{tenancy.RoleAdmin, strings.ToUpper(tenancy.RoleAdmin), "Admin"},
	})
	if err != nil {
		t.Fatalf("CreateMembership() with case-variant duplicate slugs error = %v, want nil", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}

	var links int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM organization_membership_roles WHERE membership_id = $1`, membershipID).Scan(&links); err != nil {
		t.Fatalf("count membership role links: %v", err)
	}
	if links != 1 {
		t.Errorf("membership role links = %d, want 1 (case-variant slugs name the same Role)", links)
	}
	var slug string
	if err := pool.QueryRow(ctx, `
		SELECT r.slug
		FROM organization_membership_roles mr
		JOIN organization_roles r ON r.organization_id = mr.organization_id AND r.id = mr.role_id
		WHERE mr.membership_id = $1`, membershipID).Scan(&slug); err != nil {
		t.Fatalf("read linked role: %v", err)
	}
	if slug != tenancy.RoleAdmin {
		t.Errorf("linked role slug = %q, want %q", slug, tenancy.RoleAdmin)
	}
}

func TestCreateMembershipRejectsMissingOrUnknownRoles(t *testing.T) {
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
			_, err = service.CreateMembership(ctx, tx, tenancy.CreateMembershipInput{
				OrganizationID: org.ID,
				UserID:         userID,
				RoleSlugs:      tc.roles,
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("CreateMembership() error = %v, want %v", err, tc.want)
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

// globalTables are the public tables that belong to the Instance or the
// platform rather than to one Organization. Every other public table is
// Organization-owned and must carry organization_id and composite Organization
// foreign keys. Adding an entry here is an explicit decision, so every entry
// states why the table is not scoped to one Organization.
var globalTables = map[string]string{
	"goose_db_version": "goose migration ledger",
	"instance":         "the Instance-wide singleton state",
	"schema_release":   "migration compatibility metadata",
	"deks":             "key material rows, currently the Instance-wide System DEK",
	"audit_log":        "the partitioned Audit Log, whose Audit Events may belong to an Instance, Organization or Project; audit_log_YYYY_MM partitions are children of this table and are not listed separately",
	"users":            "Instance-wide Users, who can hold Memberships in several Organizations",
	"user_sessions":    "Instance-wide User Sessions belong to a User, not an Organization",
	"organizations":    "the Organization root table itself",
}

// checkOrganizationOwnershipGuardrail checks the public schema against the
// guardrail: every table is either an allowlisted global table or an
// Organization-owned table with organization_id NOT NULL, an
// (organization_id) -> organizations(id) foreign key and composite foreign
// keys to every other Organization-owned table.
func checkOrganizationOwnershipGuardrail(t *testing.T, ctx context.Context, pool *pgxpool.Pool, global map[string]string) error {
	t.Helper()
	rows, err := pool.Query(ctx, `
		SELECT c.relname
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public'
		  AND c.relkind IN ('r', 'p')
		  AND NOT c.relispartition
		ORDER BY c.relname`)
	if err != nil {
		return fmt.Errorf("list public tables: %w", err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return fmt.Errorf("scan public table: %w", err)
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate public tables: %w", err)
	}
	actual := make(map[string]bool, len(tables))
	for _, table := range tables {
		actual[table] = true
	}
	var problems []string
	for name := range global {
		if !actual[name] {
			problems = append(problems, fmt.Sprintf("allowlisted global table %s does not exist in the public schema", name))
		}
	}
	organizationOwned := make(map[string]bool, len(tables))
	for _, table := range tables {
		if _, isGlobal := global[table]; !isGlobal {
			organizationOwned[table] = true
		}
	}
	for _, want := range []string{"organization_roles", "organization_memberships", "organization_membership_roles"} {
		if !organizationOwned[want] {
			problems = append(problems, fmt.Sprintf("expected Organization-owned table %s is missing", want))
		}
	}
	for _, table := range tables {
		if !organizationOwned[table] {
			continue
		}
		var organizationIDNotNull bool
		err := pool.QueryRow(ctx, `
			SELECT a.attnotnull
			FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			JOIN pg_attribute a ON a.attrelid = c.oid
			WHERE n.nspname = 'public' AND c.relname = $1
			  AND a.attname = 'organization_id'
			  AND a.attnum > 0 AND NOT a.attisdropped`, table).Scan(&organizationIDNotNull)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			problems = append(problems, fmt.Sprintf("%s is not allowlisted as a global table and has no organization_id column", table))
		case err != nil:
			return fmt.Errorf("read organization_id of %s: %w", table, err)
		case !organizationIDNotNull:
			problems = append(problems, fmt.Sprintf("%s.organization_id must be NOT NULL", table))
		}
		anchored := false
		for _, key := range foreignKeys(t, ctx, pool, table) {
			if key.ref == "organizations" {
				if len(key.cols) == 1 && key.cols[0] == "organization_id" && len(key.refCols) == 1 && key.refCols[0] == "id" {
					anchored = true
				} else {
					problems = append(problems, fmt.Sprintf("%s foreign key %s references organizations as %v -> %v, want (organization_id) -> (id)", table, key.name, key.cols, key.refCols))
				}
			}
			if !organizationOwned[key.ref] {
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
				problems = append(problems, fmt.Sprintf("%s foreign key %s -> %s is not composite with organization_id (columns %v)", table, key.name, key.ref, key.cols))
				continue
			}
			if key.refCols[orgIndex] != "organization_id" {
				problems = append(problems, fmt.Sprintf("%s foreign key %s references %s.%s as the Organization column, want organization_id", table, key.name, key.ref, key.refCols[orgIndex]))
			}
		}
		if !anchored {
			problems = append(problems, fmt.Sprintf("%s has no (organization_id) -> organizations(id) foreign key", table))
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func TestEveryOrganizationOwnedTableHasItsCompositeOrganizationForeignKeys(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)

	if err := checkOrganizationOwnershipGuardrail(t, ctx, pool, globalTables); err != nil {
		t.Fatalf("schema guardrail failed on the migrated schema: %v", err)
	}

	createTable := func(t *testing.T, statement string) {
		t.Helper()
		if _, err := pool.Exec(ctx, statement); err != nil {
			t.Fatalf("create test table: %v", err)
		}
	}
	dropTables := func(t *testing.T, names ...string) {
		t.Helper()
		t.Cleanup(func() {
			for _, name := range names {
				if _, err := pool.Exec(context.Background(), `DROP TABLE IF EXISTS `+name+` CASCADE`); err != nil {
					t.Errorf("drop test table %s: %v", name, err)
				}
			}
		})
	}

	t.Run("rejects a stale allowlist entry", func(t *testing.T) {
		stale := maps.Clone(globalTables)
		stale["retired_table"] = "renamed away"
		err := checkOrganizationOwnershipGuardrail(t, ctx, pool, stale)
		if err == nil || !strings.Contains(err.Error(), "retired_table") {
			t.Fatalf("guardrail = %v, want an error naming the stale allowlist entry retired_table", err)
		}
	})

	t.Run("rejects a table without organization_id", func(t *testing.T) {
		createTable(t, `CREATE TABLE projects (id uuid PRIMARY KEY)`)
		dropTables(t, "projects")
		err := checkOrganizationOwnershipGuardrail(t, ctx, pool, globalTables)
		if err == nil || !strings.Contains(err.Error(), "projects") || !strings.Contains(err.Error(), "has no organization_id column") {
			t.Fatalf("guardrail = %v, want an error naming projects and its missing organization_id", err)
		}
	})

	t.Run("rejects a nullable organization_id", func(t *testing.T) {
		createTable(t, `CREATE TABLE projects (id uuid PRIMARY KEY, organization_id uuid REFERENCES organizations (id))`)
		dropTables(t, "projects")
		err := checkOrganizationOwnershipGuardrail(t, ctx, pool, globalTables)
		if err == nil || !strings.Contains(err.Error(), "projects.organization_id must be NOT NULL") {
			t.Fatalf("guardrail = %v, want an error requiring projects.organization_id NOT NULL", err)
		}
	})

	t.Run("rejects an organization_id without the anchoring foreign key", func(t *testing.T) {
		createTable(t, `CREATE TABLE projects (id uuid PRIMARY KEY, organization_id uuid NOT NULL)`)
		dropTables(t, "projects")
		err := checkOrganizationOwnershipGuardrail(t, ctx, pool, globalTables)
		if err == nil || !strings.Contains(err.Error(), "projects has no (organization_id) -> organizations(id) foreign key") {
			t.Fatalf("guardrail = %v, want an error requiring the anchoring foreign key on projects", err)
		}
	})

	t.Run("rejects a single-column reference to another Organization-owned table", func(t *testing.T) {
		createTable(t, `CREATE TABLE projects (id uuid PRIMARY KEY, organization_id uuid NOT NULL REFERENCES organizations (id))`)
		createTable(t, `CREATE TABLE project_environments (id uuid PRIMARY KEY, organization_id uuid NOT NULL REFERENCES organizations (id), project_id uuid NOT NULL REFERENCES projects (id))`)
		dropTables(t, "project_environments", "projects")
		err := checkOrganizationOwnershipGuardrail(t, ctx, pool, globalTables)
		if err == nil || !strings.Contains(err.Error(), "project_environments foreign key project_environments_project_id_fkey -> projects is not composite with organization_id") {
			t.Fatalf("guardrail = %v, want an error rejecting the single-column project_id reference", err)
		}
	})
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
			Name:  "Other Organization",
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
	membershipA, err := service.CreateMembership(ctx, tx, tenancy.CreateMembershipInput{
		OrganizationID: orgA.ID,
		UserID:         userID,
		RoleSlugs:      []string{tenancy.RoleAdmin},
	})
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("CreateMembership(Organization A) error = %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit membership: %v", err)
	}
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	membershipB, err := service.CreateMembership(ctx, tx, tenancy.CreateMembershipInput{
		OrganizationID: orgB.ID,
		UserID:         userID,
		RoleSlugs:      []string{tenancy.RoleAdmin},
	})
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("CreateMembership(Organization B) error = %v", err)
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
		{name: "membership of the other Organization with the first Organization", orgID: orgA.ID, membershipID: membershipB, roleID: roleAAdmin},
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
