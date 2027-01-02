package identity_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/Mirai3103/scytale/internal/testleak"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func newSetupService(pool *pgxpool.Pool, clock *testClock, required bool, token string) *identity.Service {
	auditService := audit.New(pool, audit.Options{Now: clock.Now})
	return identity.New(pool, identity.Options{
		Audit:                  auditService,
		Tenancy:                tenancy.New(pool, tenancy.Options{Audit: auditService}),
		Now:                    clock.Now,
		WebSessionIdleTTL:      sessionIdleTTL,
		WebSessionMaxTTL:       sessionMaxTTL,
		BootstrapToken:         redact.New(token),
		BootstrapTokenRequired: required,
	})
}

func validSetupInput(password string) identity.SetupInput {
	return identity.SetupInput{
		Name:             "Ada Lovelace",
		Email:            "  Ada@Example.COM  ",
		Password:         redact.New(password),
		OrganizationName: testOrgName,
		BootstrapToken:   redact.New("setup token 1"),
		RequestInfo: identity.RequestInfo{
			RequestID: "req-setup-1",
			ClientIP:  "203.0.113.9",
			UserAgent: "test-agent/1.0",
		},
	}
}

func countRows(t *testing.T, pool *pgxpool.Pool, table string) int {
	t.Helper()
	var count int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM `+table).Scan(&count); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return count
}

func TestSetupCreatesInstanceAdminOrganizationSessionAndAuditEvents(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	service := newSetupService(pool, clock, true, markers.Token)

	input := validSetupInput(markers.Password)
	input.BootstrapToken = redact.New(markers.Token)
	result, err := service.Setup(ctx, input)
	if err != nil {
		t.Fatalf("Setup() error = %v", err)
	}
	if result.User.ID == "" || result.User.Name != "Ada Lovelace" || result.User.Email != "ada@example.com" || !result.User.IsInstanceAdmin {
		t.Errorf("result.User = %+v, want the new Instance Admin", result.User)
	}
	if result.OrganizationSlug != "acme-corp" {
		t.Errorf("OrganizationSlug = %q, want acme-corp", result.OrganizationSlug)
	}
	if _, err := uuid.Parse(result.OrganizationID); err != nil {
		t.Errorf("OrganizationID = %q, want a UUID", result.OrganizationID)
	}
	if result.MaxAge != int(sessionMaxTTL/time.Second) {
		t.Errorf("MaxAge = %d, want %d", result.MaxAge, int(sessionMaxTTL/time.Second))
	}
	if !result.ExpiresAt.Equal(clock.Now().Add(sessionMaxTTL)) {
		t.Errorf("ExpiresAt = %v, want %v", result.ExpiresAt, clock.Now().Add(sessionMaxTTL))
	}
	rawToken := decodeSessionToken(t, result.Token.Reveal())
	if len(rawToken) != 32 {
		t.Fatalf("decoded session token length = %d, want 32 random bytes", len(rawToken))
	}
	for _, formatted := range []string{
		fmt.Sprintf("%v", result),
		fmt.Sprintf("%+v", result),
		fmt.Sprintf("%#v", result),
	} {
		if strings.Contains(formatted, result.Token.Reveal()) {
			t.Error("formatting SetupResult reveals the session token")
		}
		if !strings.Contains(formatted, redact.Redacted) {
			t.Errorf("formatting SetupResult = %q, want %s", formatted, redact.Redacted)
		}
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal SetupResult: %v", err)
	}
	if strings.Contains(string(encoded), result.Token.Reveal()) {
		t.Error("marshaling SetupResult reveals the session token")
	}

	initialized, err := service.Initialized(ctx)
	if err != nil || !initialized {
		t.Fatalf("Initialized() = %v, %v; want true, nil after setup", initialized, err)
	}

	var email, name, passwordHash string
	var isInstanceAdmin bool
	if err := pool.QueryRow(ctx, `SELECT email, name, password_hash, is_instance_admin FROM users WHERE id = $1`, result.User.ID).
		Scan(&email, &name, &passwordHash, &isInstanceAdmin); err != nil {
		t.Fatalf("read User: %v", err)
	}
	if email != "ada@example.com" || name != "Ada Lovelace" || !isInstanceAdmin {
		t.Errorf("stored User = %q/%q/%v, want ada@example.com/Ada Lovelace/true", email, name, isInstanceAdmin)
	}
	assertStoredPasswordHash(t, passwordHash, markers.Password)

	var orgSlug, orgName string
	if err := pool.QueryRow(ctx, `SELECT slug, name FROM organizations WHERE id = $1`, result.OrganizationID).Scan(&orgSlug, &orgName); err != nil {
		t.Fatalf("read Organization: %v", err)
	}
	if orgSlug != "acme-corp" || orgName != testOrgName {
		t.Errorf("Organization = %q/%q, want acme-corp/%s", orgSlug, orgName, testOrgName)
	}
	roles := membershipRoleSlugs(t, pool, result.OrganizationID, result.User.ID)
	if len(roles) != 1 || roles[0] != "admin" {
		t.Errorf("Membership roles = %v, want [admin]", roles)
	}

	var tokenHash []byte
	var clientType string
	var createdAt, lastSeenAt, expiresAt time.Time
	if err := pool.QueryRow(ctx, `
		SELECT token_hash, client_type, created_at, last_seen_at, expires_at
		FROM user_sessions`).Scan(&tokenHash, &clientType, &createdAt, &lastSeenAt, &expiresAt); err != nil {
		t.Fatalf("read created session: %v", err)
	}
	wantHash := sha256.Sum256(rawToken)
	if !bytes.Equal(tokenHash, wantHash[:]) {
		t.Error("stored token_hash is not the SHA-256 of the 32 random token bytes")
	}
	if clientType != "web" {
		t.Errorf("client_type = %q, want web", clientType)
	}
	if !createdAt.Equal(clock.Now()) || !lastSeenAt.Equal(clock.Now()) {
		t.Errorf("created_at/last_seen_at = %v/%v, want %v", createdAt, lastSeenAt, clock.Now())
	}
	if !expiresAt.Equal(clock.Now().Add(sessionMaxTTL)) {
		t.Errorf("expires_at = %v, want %v", expiresAt, clock.Now().Add(sessionMaxTTL))
	}
	session, err := service.Authenticate(ctx, result.Token.Reveal())
	if err != nil {
		t.Fatalf("Authenticate() with the Setup session error = %v", err)
	}
	if session.User.ID != result.User.ID {
		t.Errorf("Authenticate() User.ID = %q, want %q", session.User.ID, result.User.ID)
	}

	events := testaudit.Rows(t, pool)
	if len(events) != 2 {
		t.Fatalf("audit rows = %d, want instance.bootstrapped and organization.created", len(events))
	}
	byType := map[string]testaudit.Row{}
	for _, event := range events {
		byType[event.EventType] = event
	}
	for _, eventType := range []string{string(audit.TypeInstanceBootstrapped), string(audit.TypeOrganizationCreated)} {
		row, ok := byType[eventType]
		if !ok {
			t.Fatalf("audit rows = %+v, want %s", events, eventType)
		}
		if row.Outcome != "success" || row.Scope != "instance" || row.ActorKind != "unauthenticated" || row.ActorID != "" || row.ActorName != "" {
			t.Errorf("%s = outcome %s scope %s actor %s/%q/%q, want success/instance/unauthenticated with no ID or name",
				eventType, row.Outcome, row.Scope, row.ActorKind, row.ActorID, row.ActorName)
		}
		if row.RequestID != "req-setup-1" || row.ClientIP != "203.0.113.9" || row.UserAgent != "test-agent/1.0" {
			t.Errorf("%s request metadata = %q/%q/%q, want the setup request", eventType, row.RequestID, row.ClientIP, row.UserAgent)
		}
	}
	created := byType[string(audit.TypeOrganizationCreated)]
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
	if strings.Contains(result.Token.Reveal(), markers.Password) {
		t.Error("session token unexpectedly contains the password marker")
	}
}

func membershipRoleSlugs(t *testing.T, pool *pgxpool.Pool, organizationID, userID string) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(), `
		SELECT r.slug
		FROM organization_memberships m
		JOIN organization_membership_roles mr ON mr.organization_id = m.organization_id AND mr.membership_id = m.id
		JOIN organization_roles r ON r.organization_id = mr.organization_id AND r.id = mr.role_id
		WHERE m.organization_id = $1 AND m.user_id = $2`, organizationID, userID)
	if err != nil {
		t.Fatalf("read Membership roles: %v", err)
	}
	defer rows.Close()
	var slugs []string
	for rows.Next() {
		var slug string
		if err := rows.Scan(&slug); err != nil {
			t.Fatalf("scan Membership role: %v", err)
		}
		slugs = append(slugs, slug)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate Membership roles: %v", err)
	}
	return slugs
}

func TestSetupRefusesMissingOrWrongTokenAndRecordsTheFailure(t *testing.T) {
	cases := []struct {
		name      string
		required  bool
		configure string
		provided  string
	}{
		{name: "missing token", required: true, configure: "configured token 1", provided: ""},
		{name: "wrong token of the same length", required: true, configure: "configured token 1", provided: "Configured token 1"},
		{name: "wrong token of a different length", required: true, configure: "configured token 1", provided: "short"},
		{name: "required but not configured with missing token", required: true, configure: "", provided: ""},
		{name: "required but not configured with any token", required: true, configure: "", provided: "anything"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			pool := openPool(t)
			clock := newClock()
			markers := testleak.NewMarkers(t)
			checker := testleak.NewChecker(markers)
			service := newSetupService(pool, clock, tc.required, tc.configure)

			input := validSetupInput(markers.Password)
			input.BootstrapToken = redact.New(tc.provided)
			_, err := service.Setup(ctx, input)
			if !errors.Is(err, identity.ErrBootstrapTokenInvalid) {
				t.Fatalf("Setup() error = %v, want ErrBootstrapTokenInvalid", err)
			}
			initialized, err := service.Initialized(ctx)
			if err != nil || initialized {
				t.Errorf("Initialized() = %v, %v; want false, nil", initialized, err)
			}
			for _, table := range []string{"users", "organizations", "organization_memberships", "organization_membership_roles", "user_sessions"} {
				if got := countRows(t, pool, table); got != 0 {
					t.Errorf("%s rows = %d after a refused token, want 0", table, got)
				}
			}
			events := testaudit.Rows(t, pool)
			if len(events) != 1 {
				t.Fatalf("audit rows = %d after a refused token, want only the instance.bootstrapped failure", len(events))
			}
			row := events[0]
			if row.EventType != string(audit.TypeInstanceBootstrapped) || row.Outcome != "failure" || row.Scope != "instance" ||
				row.ActorKind != "unauthenticated" || row.ActorID != "" || row.ActorName != "" {
				t.Errorf("failure row = %+v, want an unauthenticated instance.bootstrapped failure", row)
			}
			if row.RequestID != "req-setup-1" || row.ClientIP != "203.0.113.9" || row.UserAgent != "test-agent/1.0" {
				t.Errorf("failure metadata = %q/%q/%q, want the setup request", row.RequestID, row.ClientIP, row.UserAgent)
			}
			var payload map[string]any
			if err := json.Unmarshal([]byte(row.Payload), &payload); err != nil {
				t.Fatalf("decode failure payload: %v", err)
			}
			if payload["failure_reason"] != audit.FailureBadToken {
				t.Errorf("failure payload = %s, want failure_reason %s", row.Payload, audit.FailureBadToken)
			}
			if tc.provided != "" && strings.Contains(strings.Join(row.Texts(), "\n"), tc.provided) {
				t.Error("the audit failure row records the submitted token")
			}
			testaudit.CheckLeaks(t, checker, events)
		})
	}
}

func TestSetupOnAnInitializedInstanceReturnsConflictBeforeTokenCheck(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	service := newSetupService(pool, clock, true, "configured token 1")

	input := validSetupInput(testPassword)
	input.BootstrapToken = redact.New("configured token 1")
	if _, err := service.Setup(ctx, input); err != nil {
		t.Fatalf("first Setup() error = %v", err)
	}
	rowsBefore := len(testaudit.Rows(t, pool))
	for _, provided := range []string{"", "wrong token"} {
		second := validSetupInput(testPassword)
		second.Email = "other@example.com"
		second.BootstrapToken = redact.New(provided)
		if _, err := service.Setup(ctx, second); !errors.Is(err, identity.ErrAlreadyInitialized) {
			t.Fatalf("Setup() with token %q on an initialized Instance error = %v, want ErrAlreadyInitialized", provided, err)
		}
	}
	if got := len(testaudit.Rows(t, pool)); got != rowsBefore {
		t.Errorf("audit rows = %d after conflict responses, want %d (no bad_token failure)", got, rowsBefore)
	}
	for table, want := range map[string]int{"users": 1, "organizations": 1, "user_sessions": 1} {
		if got := countRows(t, pool, table); got != want {
			t.Errorf("%s rows = %d after conflict responses, want %d", table, got, want)
		}
	}
}

func TestSetupIgnoresTheTokenWhenNotRequired(t *testing.T) {
	cases := []struct {
		name      string
		configure string
		provided  string
	}{
		{name: "no token configured and none provided", configure: "", provided: ""},
		{name: "no token configured and one provided", configure: "", provided: "anything"},
		{name: "token configured and none provided", configure: "configured token 1", provided: ""},
		{name: "token configured and a wrong one provided", configure: "configured token 1", provided: "wrong"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			pool := openPool(t)
			clock := newClock()
			service := newSetupService(pool, clock, false, tc.configure)
			input := validSetupInput(testPassword)
			input.BootstrapToken = redact.New(tc.provided)
			if _, err := service.Setup(ctx, input); err != nil {
				t.Fatalf("Setup() error = %v, want success when the token is not required", err)
			}
		})
	}
}

func TestSetupRacingAttemptsHaveExactlyOneWinner(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	service := newSetupService(pool, clock, true, "configured token 1")

	start := make(chan struct{})
	results := make(chan error, 2)
	var tokenMu sync.Mutex
	var winnerToken string
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			input := validSetupInput(testPassword)
			input.BootstrapToken = redact.New("configured token 1")
			if i == 1 {
				input.Email = "race-two@example.com"
			}
			<-start
			result, err := service.Setup(ctx, input)
			if err == nil {
				tokenMu.Lock()
				winnerToken = result.Token.Reveal()
				tokenMu.Unlock()
			}
			results <- err
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)

	var successes, refusals int
	for err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, identity.ErrAlreadyInitialized):
			refusals++
		default:
			t.Errorf("Setup() error = %v, want success or ErrAlreadyInitialized", err)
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
		"user_sessions":                 1,
	} {
		if got := countRows(t, pool, table); got != want {
			t.Errorf("%s rows = %d after the race, want %d", table, got, want)
		}
	}
	if events := testaudit.Rows(t, pool); len(events) != 2 {
		t.Errorf("audit rows = %d after the race, want 2", len(events))
	}
	if _, err := service.Authenticate(ctx, winnerToken); err != nil {
		t.Errorf("the winning session does not authenticate: %v", err)
	}
}

func TestSetupRejectsInvalidInputWithoutChangingAnything(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	service := newSetupService(pool, clock, true, "configured token 1")
	longName := strings.Repeat("a", 65)
	cases := []struct {
		name   string
		modify func(*identity.SetupInput)
		want   error
	}{
		{name: "empty user name", modify: func(in *identity.SetupInput) { in.Name = "" }, want: identity.ErrInvalidUserName},
		{name: "long user name", modify: func(in *identity.SetupInput) { in.Name = longName }, want: identity.ErrInvalidUserName},
		{name: "empty organization name", modify: func(in *identity.SetupInput) { in.OrganizationName = "" }, want: tenancy.ErrInvalidOrganizationName},
		{name: "long organization name", modify: func(in *identity.SetupInput) { in.OrganizationName = longName }, want: tenancy.ErrInvalidOrganizationName},
		{name: "malformed email", modify: func(in *identity.SetupInput) { in.Email = "not-an-email" }, want: identity.ErrInvalidEmail},
		{name: "short password", modify: func(in *identity.SetupInput) { in.Password = redact.New("short") }, want: identity.ErrPasswordTooShort},
		{name: "long password", modify: func(in *identity.SetupInput) { in.Password = redact.New(strings.Repeat("p", 129)) }, want: identity.ErrPasswordTooLong},
		{name: "control character in password", modify: func(in *identity.SetupInput) { in.Password = redact.New("password with\ttab") }, want: identity.ErrPasswordControlCharacter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := validSetupInput(testPassword)
			input.BootstrapToken = redact.New("configured token 1")
			tc.modify(&input)
			_, err := service.Setup(ctx, input)
			if err == nil {
				t.Fatal("Setup() error = nil, want a validation error")
			}
			if !errors.Is(err, tc.want) {
				t.Errorf("Setup() error = %v, want %v", err, tc.want)
			}
		})
	}
	initialized, err := service.Initialized(ctx)
	if err != nil || initialized {
		t.Errorf("Initialized() = %v, %v; want false, nil after rejected inputs", initialized, err)
	}
	for _, table := range []string{"users", "organizations", "organization_memberships", "organization_membership_roles", "user_sessions"} {
		if got := countRows(t, pool, table); got != 0 {
			t.Errorf("%s rows = %d after rejected inputs, want 0", table, got)
		}
	}
	if events := testaudit.Rows(t, pool); len(events) != 0 {
		t.Errorf("audit rows = %d after validation failures, want 0", len(events))
	}
}

func TestHostBootstrapStillCreatesNoSession(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	service := newSetupService(pool, clock, true, "configured token 1")
	if _, err := service.Bootstrap(ctx, validBootstrapInput()); err != nil {
		t.Fatalf("Bootstrap() error = %v", err)
	}
	if got := countRows(t, pool, "user_sessions"); got != 0 {
		t.Errorf("user_sessions rows = %d after host bootstrap, want 0", got)
	}
}
