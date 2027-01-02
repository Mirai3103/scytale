package identity_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/Mirai3103/scytale/internal/testleak"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/argon2"
)

const (
	testPassword = "bootstrap password 1"
	testOrgName  = "Acme Corp"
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

func newService(pool *pgxpool.Pool) *identity.Service {
	auditService := audit.New(pool, audit.Options{Now: func() time.Time { return time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC) }})
	return identity.New(pool, identity.Options{
		Audit:   auditService,
		Tenancy: tenancy.New(pool, tenancy.Options{Audit: auditService}),
	})
}

func redactPassword(value string) redact.Value {
	return redact.New(value)
}

func validBootstrapInput() identity.BootstrapInput {
	return identity.BootstrapInput{
		Name:             "Ada Lovelace",
		Email:            "  Ada@Example.COM  ",
		Password:         redactPassword(testPassword),
		OrganizationName: testOrgName,
		Actor:            audit.Actor{Kind: audit.ActorServerOperator},
	}
}

func TestValidateUserNameRules(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  error
		text  string
	}{
		{name: "one character", value: "A"},
		{name: "64 characters", value: strings.Repeat("a", 64)},
		{name: "64 multi-byte characters", value: strings.Repeat("é", 64)},
		{name: "65 characters", value: strings.Repeat("a", 65), want: identity.ErrInvalidUserName, text: "1 to 64"},
		{name: "empty", value: "", want: identity.ErrInvalidUserName, text: "1 to 64"},
		{name: "spaces only", value: "   ", want: identity.ErrUserNameBlank, text: "must not be blank"},
		{name: "tab", value: "Ada\tLovelace", want: identity.ErrUserNameControlCharacter, text: "control characters"},
		{name: "newline", value: "Ada\nLovelace", want: identity.ErrUserNameControlCharacter, text: "control characters"},
		{name: "NUL", value: "Ada\x00", want: identity.ErrUserNameControlCharacter, text: "control characters"},
		{name: "invalid UTF-8", value: "Ada\xff", want: identity.ErrUserNameInvalidUTF8, text: "UTF-8"},
		{name: "spaces around text are kept", value: "  Ada  "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := identity.ValidateUserName(tc.value)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("ValidateUserName() error = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("ValidateUserName() error = %v, want %v", err, tc.want)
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

func TestBootstrapRequiresExplicitDependencies(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	auditService := audit.New(pool, audit.Options{})
	cases := []struct {
		name string
		opts identity.Options
		want string
	}{
		{name: "missing tenancy", opts: identity.Options{Audit: auditService}, want: "tenancy service"},
		{name: "missing audit", opts: identity.Options{Tenancy: tenancy.New(pool, tenancy.Options{})}, want: "audit service"},
		{name: "missing both", opts: identity.Options{}, want: "audit service"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := identity.New(pool, tc.opts).Bootstrap(ctx, validBootstrapInput())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Bootstrap() error = %v, want it to require the %s", err, tc.want)
			}
		})
	}
	if initialized, err := identity.New(pool, identity.Options{}).Initialized(ctx); err != nil || initialized {
		t.Errorf("Initialized() = %v, %v; want false, nil", initialized, err)
	}
}

func TestBootstrapRejectsMissingInstanceStateRow(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	if _, err := pool.Exec(ctx, `DELETE FROM instance`); err != nil {
		t.Fatalf("delete Instance state row: %v", err)
	}
	service := newService(pool)
	_, err := service.Bootstrap(ctx, validBootstrapInput())
	if !errors.Is(err, identity.ErrInstanceStateMissing) {
		t.Fatalf("Bootstrap() error = %v, want ErrInstanceStateMissing", err)
	}
	for _, table := range []string{"users", "organizations", "organization_memberships"} {
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if count != 0 {
			t.Errorf("%s rows = %d after a missing Instance state row, want 0", table, count)
		}
	}
}

func TestBootstrapCreatesInstanceAdminOrganizationAndAuditEvents(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	service := newService(pool)

	input := validBootstrapInput()
	input.Password = redactPassword(markers.Password)
	result, err := service.Bootstrap(ctx, input)
	if err != nil {
		t.Fatalf("Bootstrap() error = %v", err)
	}
	if _, err := uuid.Parse(result.UserID); err != nil {
		t.Fatalf("UserID = %q, want a UUID", result.UserID)
	}
	if _, err := uuid.Parse(result.OrganizationID); err != nil {
		t.Fatalf("OrganizationID = %q, want a UUID", result.OrganizationID)
	}
	if result.OrganizationSlug != "acme-corp" {
		t.Errorf("OrganizationSlug = %q, want acme-corp", result.OrganizationSlug)
	}

	initialized, err := service.Initialized(ctx)
	if err != nil || !initialized {
		t.Fatalf("Initialized() = %v, %v; want true, nil after bootstrap", initialized, err)
	}

	var (
		email, name, passwordHash string
		isInstanceAdmin           bool
	)
	if err := pool.QueryRow(ctx, `SELECT email, name, password_hash, is_instance_admin FROM users WHERE id = $1`, result.UserID).
		Scan(&email, &name, &passwordHash, &isInstanceAdmin); err != nil {
		t.Fatalf("read User: %v", err)
	}
	if email != "ada@example.com" {
		t.Errorf("stored email = %q, want trimmed lowercase ada@example.com", email)
	}
	if name != "Ada Lovelace" || !isInstanceAdmin {
		t.Errorf("User name/admin = %q/%v, want Ada Lovelace/true", name, isInstanceAdmin)
	}
	assertStoredPasswordHash(t, passwordHash, markers.Password)

	var orgSlug, orgName string
	if err := pool.QueryRow(ctx, `SELECT slug, name FROM organizations WHERE id = $1`, result.OrganizationID).Scan(&orgSlug, &orgName); err != nil {
		t.Fatalf("read Organization: %v", err)
	}
	if orgSlug != "acme-corp" || orgName != testOrgName {
		t.Errorf("Organization = %q/%q, want acme-corp/%s", orgSlug, orgName, testOrgName)
	}

	rows, err := pool.Query(ctx, `
		SELECT r.slug
		FROM organization_memberships m
		JOIN organization_membership_roles mr ON mr.organization_id = m.organization_id AND mr.membership_id = m.id
		JOIN organization_roles r ON r.organization_id = mr.organization_id AND r.id = mr.role_id
		WHERE m.organization_id = $1 AND m.user_id = $2`, result.OrganizationID, result.UserID)
	if err != nil {
		t.Fatalf("read Membership roles: %v", err)
	}
	defer rows.Close()
	var roleSlugs []string
	for rows.Next() {
		var slug string
		if err := rows.Scan(&slug); err != nil {
			t.Fatalf("scan Membership role: %v", err)
		}
		roleSlugs = append(roleSlugs, slug)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate Membership roles: %v", err)
	}
	if len(roleSlugs) != 1 || roleSlugs[0] != "admin" {
		t.Errorf("Membership roles = %v, want [admin]", roleSlugs)
	}

	events := testaudit.Rows(t, pool)
	if len(events) != 2 {
		t.Fatalf("audit rows = %d, want instance.bootstrapped and organization.created", len(events))
	}
	byType := map[string]testaudit.Row{}
	for _, event := range events {
		byType[event.EventType] = event
	}
	bootstrapped, ok := byType[string(audit.TypeInstanceBootstrapped)]
	if !ok {
		t.Fatalf("audit rows = %+v, want an instance.bootstrapped event", events)
	}
	if bootstrapped.Outcome != "success" || bootstrapped.Scope != "instance" || bootstrapped.ActorKind != "server_operator" || bootstrapped.ActorID != "" || bootstrapped.ActorName != "" {
		t.Errorf("instance.bootstrapped = outcome %s scope %s actor %s/%q/%q, want success/instance/server_operator with no ID or name",
			bootstrapped.Outcome, bootstrapped.Scope, bootstrapped.ActorKind, bootstrapped.ActorID, bootstrapped.ActorName)
	}
	created, ok := byType[string(audit.TypeOrganizationCreated)]
	if !ok {
		t.Fatalf("audit rows = %+v, want an organization.created event", events)
	}
	if created.Outcome != "success" || created.Scope != "instance" || created.ActorKind != "server_operator" {
		t.Errorf("organization.created = outcome %s scope %s actor %s, want success/instance/server_operator", created.Outcome, created.Scope, created.ActorKind)
	}
	if created.TargetID != result.OrganizationID || created.TargetName != testOrgName {
		t.Errorf("organization.created target = %q/%q, want the new Organization", created.TargetID, created.TargetName)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(created.Payload), &payload); err != nil {
		t.Fatalf("decode organization.created payload: %v", err)
	}
	if payload["organization_slug"] != "acme-corp" {
		t.Errorf("organization.created payload = %s, want slug acme-corp", created.Payload)
	}
	testaudit.CheckLeaks(t, checker, events)
}

func assertStoredPasswordHash(t *testing.T, encoded, password string) {
	t.Helper()
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" || parts[3] != "m=65536,t=2,p=1" {
		t.Fatalf("stored password_hash = %q, want the Argon2id PHC format with m=65536,t=2,p=1", encoded)
	}
	if strings.Contains(encoded, password) {
		t.Fatal("stored password_hash contains the plaintext password")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		t.Fatalf("decode stored salt: %v", err)
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		t.Fatalf("decode stored hash: %v", err)
	}
	derived := argon2.IDKey([]byte(password), salt, 2, 64*1024, 1, 32)
	if string(derived) != string(key) {
		t.Error("stored password_hash is not the Argon2id derivation of the exact password")
	}
}

func TestBootstrapWorksExactlyOnce(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	service := newService(pool)

	if _, err := service.Bootstrap(ctx, validBootstrapInput()); err != nil {
		t.Fatalf("first Bootstrap() error = %v", err)
	}
	second := validBootstrapInput()
	second.Email = "other@example.com"
	if _, err := service.Bootstrap(ctx, second); !errors.Is(err, identity.ErrAlreadyInitialized) {
		t.Fatalf("second Bootstrap() error = %v, want ErrAlreadyInitialized", err)
	}
	for table, want := range map[string]int{
		"users":                         1,
		"organizations":                 1,
		"organization_memberships":      1,
		"organization_membership_roles": 1,
		"organization_roles":            3,
	} {
		var got int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&got); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if got != want {
			t.Errorf("%s rows = %d, want %d", table, got, want)
		}
	}
	if events := testaudit.Rows(t, pool); len(events) != 2 {
		t.Errorf("audit rows = %d after a refused second bootstrap, want 2", len(events))
	}
}

func TestBootstrapRacingAttemptsHaveExactlyOneWinner(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	service := newService(pool)

	start := make(chan struct{})
	type outcome struct {
		err error
	}
	results := make(chan outcome, 2)
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			input := validBootstrapInput()
			if i == 1 {
				input.Email = "race-two@example.com"
			}
			<-start
			_, err := service.Bootstrap(ctx, input)
			results <- outcome{err: err}
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)

	var successes, refusals int
	for result := range results {
		switch {
		case result.err == nil:
			successes++
		case errors.Is(result.err, identity.ErrAlreadyInitialized):
			refusals++
		default:
			t.Errorf("Bootstrap() error = %v, want success or ErrAlreadyInitialized", result.err)
		}
	}
	if successes != 1 || refusals != 1 {
		t.Fatalf("race results = %d successes, %d refusals; want exactly one winner and one clean refusal", successes, refusals)
	}
	for table, want := range map[string]int{
		"users":                         1,
		"organizations":                 1,
		"organization_memberships":      1,
		"organization_membership_roles": 1,
	} {
		var got int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&got); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if got != want {
			t.Errorf("%s rows = %d, want %d after the race", table, got, want)
		}
	}
	initialized, err := service.Initialized(ctx)
	if err != nil || !initialized {
		t.Errorf("Initialized() = %v, %v; want true, nil", initialized, err)
	}
	if events := testaudit.Rows(t, pool); len(events) != 2 {
		t.Errorf("audit rows = %d after the race, want 2", len(events))
	}
}

func TestBootstrapRejectsInvalidInputWithoutChangingAnything(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	service := newService(pool)

	longName := strings.Repeat("a", 65)
	cases := []struct {
		name   string
		modify func(*identity.BootstrapInput)
		want   error
		text   string
		secret string
	}{
		{name: "empty user name", modify: func(in *identity.BootstrapInput) { in.Name = "" }, want: identity.ErrInvalidUserName, text: "1 to 64"},
		{name: "long user name", modify: func(in *identity.BootstrapInput) { in.Name = longName }, want: identity.ErrInvalidUserName, text: "1 to 64", secret: longName},
		{name: "blank user name", modify: func(in *identity.BootstrapInput) { in.Name = "   " }, want: identity.ErrUserNameBlank, text: "must not be blank"},
		{name: "control character in user name", modify: func(in *identity.BootstrapInput) { in.Name = "Ada\tLovelace" }, want: identity.ErrUserNameControlCharacter, text: "control characters", secret: "Ada\tLovelace"},
		{name: "invalid UTF-8 user name", modify: func(in *identity.BootstrapInput) { in.Name = "Ada\xff" }, want: identity.ErrUserNameInvalidUTF8, text: "UTF-8", secret: "Ada\xff"},
		{name: "empty organization name", modify: func(in *identity.BootstrapInput) { in.OrganizationName = "" }, want: tenancy.ErrInvalidOrganizationName, text: "organization name must be 1 to 64"},
		{name: "long organization name", modify: func(in *identity.BootstrapInput) { in.OrganizationName = longName }, want: tenancy.ErrInvalidOrganizationName, text: "organization name must be 1 to 64", secret: longName},
		{name: "blank organization name", modify: func(in *identity.BootstrapInput) { in.OrganizationName = "   " }, want: tenancy.ErrOrganizationNameBlank, text: "organization name must not be blank"},
		{name: "control character in organization name", modify: func(in *identity.BootstrapInput) { in.OrganizationName = "Acme\tCorp" }, want: tenancy.ErrOrganizationNameControlCharacter, text: "organization name must not contain control characters", secret: "Acme\tCorp"},
		{name: "invalid UTF-8 organization name", modify: func(in *identity.BootstrapInput) { in.OrganizationName = "Acme\xff" }, want: tenancy.ErrOrganizationNameInvalidUTF8, text: "organization name must be valid UTF-8", secret: "Acme\xff"},
		{name: "empty email", modify: func(in *identity.BootstrapInput) { in.Email = "   " }, want: identity.ErrInvalidEmail},
		{name: "malformed email", modify: func(in *identity.BootstrapInput) { in.Email = "not-an-email" }, want: identity.ErrInvalidEmail, secret: "not-an-email"},
		{name: "email with inner space", modify: func(in *identity.BootstrapInput) { in.Email = "a b@example.com" }, want: identity.ErrInvalidEmail, secret: "a b@example.com"},
		{name: "email with two at signs", modify: func(in *identity.BootstrapInput) { in.Email = "a@b@example.com" }, want: identity.ErrInvalidEmail, secret: "a@b@example.com"},
		{name: "short password", modify: func(in *identity.BootstrapInput) { in.Password = redactPassword("short") }, want: identity.ErrPasswordTooShort, secret: "short"},
		{name: "long password", modify: func(in *identity.BootstrapInput) { in.Password = redactPassword(strings.Repeat("p", 129)) }, want: identity.ErrPasswordTooLong, secret: strings.Repeat("p", 129)},
		{name: "control character in password", modify: func(in *identity.BootstrapInput) { in.Password = redactPassword("password with\ttab") }, want: identity.ErrPasswordControlCharacter, secret: "password with\ttab"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := validBootstrapInput()
			tc.modify(&input)
			_, err := service.Bootstrap(ctx, input)
			if err == nil {
				t.Fatal("Bootstrap() error = nil, want a validation error")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("Bootstrap() error = %v, want %v", err, tc.want)
			}
			if tc.text != "" && !strings.Contains(err.Error(), tc.text) {
				t.Errorf("Bootstrap() error = %q, want it to name %q", err, tc.text)
			}
			if tc.secret != "" && strings.Contains(err.Error(), tc.secret) {
				t.Errorf("Bootstrap() error = %q echoes the rejected value", err)
			}
		})
	}
	initialized, err := service.Initialized(ctx)
	if err != nil || initialized {
		t.Errorf("Initialized() = %v, %v; want false, nil after rejected inputs", initialized, err)
	}
	for _, table := range []string{"users", "organizations", "organization_memberships", "organization_membership_roles"} {
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if count != 0 {
			t.Errorf("%s rows = %d after rejected inputs, want 0", table, count)
		}
	}
}

func TestBootstrapRejectsEmailAlreadyInUseAcrossTheInstance(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	service := newService(pool)
	userID, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("NewV7: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO users (id, email, name, password_hash, is_instance_admin)
		VALUES ($1, 'ada@example.com', 'Existing', '$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$aGFzaA', false)`, userID.String()); err != nil {
		t.Fatalf("seed existing User: %v", err)
	}

	input := validBootstrapInput()
	input.Email = " ADA@Example.com "
	_, err = service.Bootstrap(ctx, input)
	if !errors.Is(err, identity.ErrEmailInUse) {
		t.Fatalf("Bootstrap() error = %v, want ErrEmailInUse", err)
	}
	if strings.Contains(strings.ToLower(err.Error()), "ada@example.com") {
		t.Errorf("Bootstrap() error = %q echoes the email", err)
	}
	initialized, err := service.Initialized(ctx)
	if err != nil || initialized {
		t.Errorf("Initialized() = %v, %v; want false, nil after the failed claim rolled back", initialized, err)
	}
	var users, orgs int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&users); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM organizations`).Scan(&orgs); err != nil {
		t.Fatalf("count organizations: %v", err)
	}
	if users != 1 || orgs != 0 {
		t.Errorf("users/organizations = %d/%d after failed bootstrap, want 1/0", users, orgs)
	}
}
