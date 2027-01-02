package httpapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/httpapi"
	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/logging"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/Mirai3103/scytale/internal/testleak"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type setupFixture struct {
	api     *httpapi.API
	pool    *pgxpool.Pool
	clock   *authClock
	service *identity.Service
	tenancy *tenancy.Service
	markers testleak.Markers
	cookie  string
	logs    *bytes.Buffer
	token   string
}

func newSetupFixture(t *testing.T, required bool, token string, cookieInsecure bool, publicURLRaw string, trustedOrigins []string) *setupFixture {
	t.Helper()
	ctx := context.Background()
	pool, err := postgres.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)
	clock := &authClock{now: time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)}
	auditService := audit.New(pool, audit.Options{Now: clock.Now})
	if err := auditService.EnsurePartitions(ctx); err != nil {
		t.Fatalf("EnsurePartitions() error = %v", err)
	}
	tenancyService := tenancy.New(pool, tenancy.Options{Audit: auditService})
	service := identity.New(pool, identity.Options{
		Audit:                  auditService,
		Tenancy:                tenancyService,
		Now:                    clock.Now,
		WebSessionIdleTTL:      testSessionIdleTTL,
		WebSessionMaxTTL:       testSessionMaxTTL,
		BootstrapToken:         redact.New(token),
		BootstrapTokenRequired: required,
	})
	publicURL, err := url.Parse(publicURLRaw)
	if err != nil {
		t.Fatalf("parse public URL: %v", err)
	}
	var logs bytes.Buffer
	logger := logging.New(&logs, slog.LevelInfo)
	api := httpapi.New(httpapi.Options{
		Logger:                 logger,
		Instance:               service,
		Sessions:               service,
		Organizations:          tenancyService,
		CookieInsecure:         cookieInsecure,
		PublicURL:              publicURL,
		TrustedOrigins:         trustedOrigins,
		BootstrapTokenRequired: required,
	})
	cookieName := "__Host-scytale_session"
	if cookieInsecure {
		cookieName = "scytale_session"
	}
	return &setupFixture{
		api:     api,
		pool:    pool,
		clock:   clock,
		service: service,
		tenancy: tenancyService,
		markers: testleak.NewMarkers(t),
		cookie:  cookieName,
		logs:    &logs,
		token:   token,
	}
}

func setupJSON(t *testing.T, name, email, password, organization, token string, includeToken bool) string {
	t.Helper()
	body := map[string]string{
		"name":              name,
		"email":             email,
		"password":          password,
		"organization_name": organization,
	}
	if includeToken {
		body["bootstrap_token"] = token
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encode setup body: %v", err)
	}
	return string(encoded)
}

func (f *setupFixture) validJSON(t *testing.T) string {
	t.Helper()
	return setupJSON(t, "Ada Lovelace", "  Ada@Example.COM  ", f.markers.Password, "Acme Corp", f.token, true)
}

func (f *setupFixture) request(method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	if body != "" {
		if headers == nil {
			headers = map[string]string{}
		}
		if _, ok := headers["Content-Type"]; !ok {
			headers["Content-Type"] = "application/json"
		}
	}
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	rec := httptest.NewRecorder()
	f.api.ServeHTTP(rec, req)
	return rec
}

func (f *setupFixture) scanLeaks(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	checker := testleak.NewChecker(f.markers)
	checker.Check(t, "response body", rec.Body.String())
	for name, values := range rec.Header() {
		checker.Check(t, "response header "+name, strings.Join(values, "\n"))
	}
	checker.Check(t, "request logs", f.logs.String())
	testaudit.CheckLeaks(t, checker, testaudit.Rows(t, f.pool))
}

func (f *setupFixture) count(t *testing.T, table string) int {
	t.Helper()
	var count int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM `+table).Scan(&count); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return count
}

func (f *setupFixture) initialized(t *testing.T) bool {
	t.Helper()
	initialized, err := f.service.Initialized(context.Background())
	if err != nil {
		t.Fatalf("Initialized() error = %v", err)
	}
	return initialized
}

func TestSetupClaimsInstanceStartsSessionAndRecordsAuditEvents(t *testing.T) {
	f := newSetupFixtureWithToken(t, testleak.NewMarkers(t))

	rec := f.request(http.MethodPost, "/api/v1/instance/setup", f.validJSON(t), map[string]string{
		"User-Agent": "setup-test-agent/1.0",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("setup status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	requestID := rec.Header().Get("X-Request-Id")
	if requestID == "" {
		t.Fatal("missing X-Request-Id response header")
	}

	cookieHeader := rec.Header().Get("Set-Cookie")
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("Set-Cookie count = %d, want 1 (%q)", len(cookies), cookieHeader)
	}
	cookie := cookies[0]
	if cookie.Name != "__Host-scytale_session" {
		t.Errorf("cookie name = %q, want __Host-scytale_session", cookie.Name)
	}
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" {
		t.Errorf("cookie = %+v, want HttpOnly, Secure, SameSite=Lax, Path=/", cookie)
	}
	if cookie.MaxAge != int(testSessionMaxTTL/time.Second) {
		t.Errorf("cookie MaxAge = %d, want %d", cookie.MaxAge, int(testSessionMaxTTL/time.Second))
	}
	if want := f.clock.Now().Add(testSessionMaxTTL); !cookie.Expires.Equal(want) {
		t.Errorf("cookie Expires = %v, want %v", cookie.Expires, want)
	}
	rawToken, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil || len(rawToken) != 32 {
		t.Fatalf("cookie value is not 32 random bytes of base64url (err=%v, len=%d)", err, len(rawToken))
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("setup body is not JSON: %v (%s)", err, rec.Body.String())
	}
	userID, _ := body["id"].(string)
	if _, err := uuid.Parse(userID); err != nil {
		t.Errorf("body id = %v, want a User UUID", body["id"])
	}
	if body["name"] != "Ada Lovelace" || body["email"] != "ada@example.com" || body["is_instance_admin"] != true {
		t.Errorf("setup body = %v, want the new Instance Admin", body)
	}
	if strings.Contains(rec.Body.String(), cookie.Value) {
		t.Error("setup JSON body contains the session token")
	}

	var storedHash []byte
	if err := f.pool.QueryRow(context.Background(), `SELECT token_hash FROM user_sessions`).Scan(&storedHash); err != nil {
		t.Fatalf("read session token hash: %v", err)
	}
	wantHash := sha256.Sum256(rawToken)
	if !bytes.Equal(storedHash, wantHash[:]) {
		t.Error("stored token_hash is not the SHA-256 of the 32 random token bytes")
	}
	if got := f.count(t, "users"); got != 1 {
		t.Errorf("users = %d, want 1", got)
	}
	if got := f.count(t, "organizations"); got != 1 {
		t.Errorf("organizations = %d, want 1", got)
	}
	if got := f.count(t, "organization_memberships"); got != 1 {
		t.Errorf("organization_memberships = %d, want 1", got)
	}
	if got := f.count(t, "user_sessions"); got != 1 {
		t.Errorf("user_sessions = %d, want 1", got)
	}

	rows := testaudit.Rows(t, f.pool)
	if len(rows) != 2 {
		t.Fatalf("audit rows = %d, want instance.bootstrapped and organization.created", len(rows))
	}
	byType := map[string]testaudit.Row{}
	for _, row := range rows {
		byType[row.EventType] = row
	}
	for _, eventType := range []string{string(audit.TypeInstanceBootstrapped), string(audit.TypeOrganizationCreated)} {
		row, ok := byType[eventType]
		if !ok {
			t.Fatalf("audit rows = %+v, want %s", rows, eventType)
		}
		if row.Outcome != "success" || row.Scope != "instance" || row.ActorKind != "unauthenticated" || row.ActorID != "" || row.ActorName != "" {
			t.Errorf("%s = %s/%s/%s, want success/instance/unauthenticated with no ID or name", eventType, row.Outcome, row.Scope, row.ActorKind)
		}
		if row.RequestID != requestID || row.ClientIP != "192.0.2.1" || row.UserAgent != "setup-test-agent/1.0" {
			t.Errorf("%s metadata = %q/%q/%q, want request %q/192.0.2.1/setup-test-agent/1.0", eventType, row.RequestID, row.ClientIP, row.UserAgent, requestID)
		}
	}

	cookieValue := f.cookie + "=" + cookie.Value
	me := f.request(http.MethodGet, "/api/v1/users/me", "", map[string]string{"Cookie": cookieValue})
	if me.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/users/me with the setup session = %d, want 200 (%s)", me.Code, me.Body.String())
	}
	organizations := f.request(http.MethodGet, "/api/v1/organizations", "", map[string]string{"Cookie": cookieValue})
	if organizations.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/organizations with the setup session = %d, want 200 (%s)", organizations.Code, organizations.Body.String())
	}
	var listed []map[string]any
	if err := json.Unmarshal(organizations.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode organizations: %v", err)
	}
	if len(listed) != 1 || listed[0]["slug"] != "acme-corp" || listed[0]["name"] != "Acme Corp" {
		t.Errorf("organizations = %v, want the new Acme Corp Organization", listed)
	}
	f.scanLeaks(t, rec)
}

func newSetupFixtureWithToken(t *testing.T, markers testleak.Markers) *setupFixture {
	t.Helper()
	f := newSetupFixture(t, true, markers.Token, false, "https://scytale.example.com", nil)
	f.markers = markers
	return f
}

func TestSetupOnAnInitializedInstanceReturnsConflictBeforeTokenCheck(t *testing.T) {
	f := newSetupFixture(t, true, "configured setup token", false, "https://scytale.example.com", nil)
	if _, err := f.service.Bootstrap(context.Background(), identity.BootstrapInput{
		Name:             "Ada Lovelace",
		Email:            "ada@example.com",
		Password:         redact.New(f.markers.Password),
		OrganizationName: "Acme Corp",
		Actor:            audit.Actor{Kind: audit.ActorServerOperator},
	}); err != nil {
		t.Fatalf("Bootstrap() error = %v", err)
	}
	before := testaudit.Rows(t, f.pool)
	for _, tc := range []struct {
		name  string
		token string
	}{
		{"missing token", ""},
		{"wrong token", "not the configured token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.request(http.MethodPost, "/api/v1/instance/setup", setupJSON(t,
				"Other Person", "other@example.com", f.markers.Password, "Other Org", tc.token, tc.token != ""), nil)
			if rec.Code != http.StatusConflict {
				t.Fatalf("status = %d, want 409 (%s)", rec.Code, rec.Body.String())
			}
			problem := decodeProblemDocument(t, rec, httpapi.CodeConflict)
			if len(problem.Errors) != 0 {
				t.Errorf("errors = %v, want empty", problem.Errors)
			}
			if len(rec.Result().Cookies()) != 0 {
				t.Error("409 response set a cookie")
			}
			f.scanLeaks(t, rec)
		})
	}
	if after := len(testaudit.Rows(t, f.pool)); after != len(before) {
		t.Errorf("audit rows = %d after conflict responses, want %d (no bad_token failure)", after, len(before))
	}
	if got := f.count(t, "users"); got != 1 {
		t.Errorf("users = %d, want 1", got)
	}
	if got := f.count(t, "user_sessions"); got != 0 {
		t.Errorf("user_sessions = %d, want 0", got)
	}
}

func TestSetupRefusesMissingOrWrongTokenWith403AndRecordsTheFailure(t *testing.T) {
	cases := []struct {
		name         string
		required     bool
		configure    string
		includeToken bool
		submitted    string
	}{
		{name: "missing token", required: true, configure: "configured setup token"},
		{name: "wrong token", required: true, configure: "configured setup token", includeToken: true, submitted: "wrong setup token"},
		{name: "required but not configured, no token", required: true, configure: ""},
		{name: "required but not configured, any token", required: true, configure: "", includeToken: true, submitted: "anything"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSetupFixture(t, tc.required, tc.configure, false, "https://scytale.example.com", nil)
			rec := f.request(http.MethodPost, "/api/v1/instance/setup", setupJSON(t,
				"Ada Lovelace", "ada@example.com", f.markers.Password, "Acme Corp", tc.submitted, tc.includeToken),
				map[string]string{"User-Agent": "setup-test-agent/1.0"})
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403 (%s)", rec.Code, rec.Body.String())
			}
			problem := decodeProblemDocument(t, rec, httpapi.CodeForbidden)
			if problem.Detail == "" {
				t.Error("403 detail is empty")
			}
			if len(rec.Result().Cookies()) != 0 {
				t.Error("refused setup set a cookie")
			}
			for _, table := range []string{"users", "organizations", "organization_memberships", "organization_membership_roles", "user_sessions"} {
				if got := f.count(t, table); got != 0 {
					t.Errorf("%s rows = %d after a refused token, want 0", table, got)
				}
			}
			if f.initialized(t) {
				t.Error("instance initialized after a refused token, want false")
			}
			rows := testaudit.Rows(t, f.pool)
			if len(rows) != 1 {
				t.Fatalf("audit rows = %d after a refused token, want only the instance.bootstrapped failure", len(rows))
			}
			row := rows[0]
			if row.EventType != string(audit.TypeInstanceBootstrapped) || row.Outcome != "failure" || row.Scope != "instance" ||
				row.ActorKind != "unauthenticated" || row.ActorID != "" || row.ActorName != "" {
				t.Errorf("failure row = %+v, want an unauthenticated instance.bootstrapped failure", row)
			}
			if row.RequestID != rec.Header().Get("X-Request-Id") || row.ClientIP != "192.0.2.1" || row.UserAgent != "setup-test-agent/1.0" {
				t.Errorf("failure metadata = %q/%q/%q, want request id/192.0.2.1/setup-test-agent/1.0",
					row.RequestID, row.ClientIP, row.UserAgent)
			}
			var payload map[string]any
			if err := json.Unmarshal([]byte(row.Payload), &payload); err != nil {
				t.Fatalf("decode failure payload: %v", err)
			}
			if payload["failure_reason"] != audit.FailureBadToken {
				t.Errorf("failure payload = %s, want failure_reason %s", row.Payload, audit.FailureBadToken)
			}
			if tc.submitted != "" && strings.Contains(strings.Join(row.Texts(), "\n"), tc.submitted) {
				t.Error("the audit failure row records the submitted token")
			}
			f.scanLeaks(t, rec)
		})
	}
}

func TestSetupRequiresNoTokenOnLoopback(t *testing.T) {
	f := newSetupFixture(t, false, "configured setup token", true, "http://localhost:8080", nil)
	rec := f.request(http.MethodPost, "/api/v1/instance/setup", setupJSON(t,
		"Ada Lovelace", "ada@example.com", f.markers.Password, "Acme Corp", "wrong token", true), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 on a loopback public URL (%s)", rec.Code, rec.Body.String())
	}
	cookie := rec.Result().Cookies()[0]
	if cookie.Name != "scytale_session" || cookie.Secure {
		t.Errorf("cookie = %+v, want the plain scytale_session cookie without Secure", cookie)
	}
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" {
		t.Errorf("cookie = %+v, want HttpOnly, SameSite=Lax, Path=/", cookie)
	}
	if !f.initialized(t) {
		t.Error("instance initialized = false after loopback setup, want true")
	}
	f.scanLeaks(t, rec)
}

func TestSetupValidationErrorsMapToBodyFields(t *testing.T) {
	f := newSetupFixture(t, true, "configured setup token", false, "https://scytale.example.com", nil)
	validToken := "configured setup token"

	t.Run("missing fields", func(t *testing.T) {
		rec := f.request(http.MethodPost, "/api/v1/instance/setup", `{}`, nil)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d, want 422 (%s)", rec.Code, rec.Body.String())
		}
		problem := decodeProblemDocument(t, rec, httpapi.CodeValidationFailed)
		locations := map[string]bool{}
		for _, field := range problem.Errors {
			locations[field["location"]] = true
		}
		for _, want := range []string{"body.name", "body.email", "body.password", "body.organization_name"} {
			if !locations[want] {
				t.Errorf("errors = %v, want a field error at %s", problem.Errors, want)
			}
		}
		f.scanLeaks(t, rec)
	})

	longName := strings.Repeat("a", 65)
	longOrganization := strings.Repeat("b", 65)
	longPassword := strings.Repeat("p", 129)
	cases := []struct {
		name     string
		body     string
		location string
		message  string
	}{
		{
			name:     "empty name",
			body:     setupJSON(t, "", "ada@example.com", f.markers.Password, "Acme Corp", validToken, true),
			location: "body.name",
			message:  "1 to 64",
		},
		{
			name:     "long name",
			body:     setupJSON(t, longName, "ada@example.com", f.markers.Password, "Acme Corp", validToken, true),
			location: "body.name",
			message:  "1 to 64",
		},
		{
			name:     "blank name",
			body:     setupJSON(t, "   ", "ada@example.com", f.markers.Password, "Acme Corp", validToken, true),
			location: "body.name",
			message:  "must not be blank",
		},
		{
			name:     "control character in name",
			body:     setupJSON(t, "Ada\tLovelace", "ada@example.com", f.markers.Password, "Acme Corp", validToken, true),
			location: "body.name",
			message:  "control characters",
		},
		{
			name:     "malformed email",
			body:     setupJSON(t, "Ada Lovelace", "not-an-email-"+f.markers.Password, f.markers.Password, "Acme Corp", validToken, true),
			location: "body.email",
			message:  "valid email",
		},
		{
			name:     "short password",
			body:     setupJSON(t, "Ada Lovelace", "ada@example.com", "short", "Acme Corp", validToken, true),
			location: "body.password",
			message:  "at least 12",
		},
		{
			name:     "long password",
			body:     setupJSON(t, "Ada Lovelace", "ada@example.com", longPassword, "Acme Corp", validToken, true),
			location: "body.password",
			message:  "at most 128",
		},
		{
			name:     "control character in password",
			body:     setupJSON(t, "Ada Lovelace", "ada@example.com", "password with\ttab", "Acme Corp", validToken, true),
			location: "body.password",
			message:  "control characters",
		},
		{
			name:     "empty organization name",
			body:     setupJSON(t, "Ada Lovelace", "ada@example.com", f.markers.Password, "", validToken, true),
			location: "body.organization_name",
			message:  "1 to 64",
		},
		{
			name:     "long organization name",
			body:     setupJSON(t, "Ada Lovelace", "ada@example.com", f.markers.Password, longOrganization, validToken, true),
			location: "body.organization_name",
			message:  "1 to 64",
		},
		{
			name:     "blank organization name",
			body:     setupJSON(t, "Ada Lovelace", "ada@example.com", f.markers.Password, "   ", validToken, true),
			location: "body.organization_name",
			message:  "must not be blank",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.request(http.MethodPost, "/api/v1/instance/setup", tc.body, nil)
			if rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422 (%s)", rec.Code, rec.Body.String())
			}
			problem := decodeProblemDocument(t, rec, httpapi.CodeValidationFailed)
			if len(problem.Errors) != 1 || problem.Errors[0]["location"] != tc.location {
				t.Fatalf("errors = %v, want one error at %s", problem.Errors, tc.location)
			}
			if !strings.Contains(problem.Errors[0]["message"], tc.message) {
				t.Errorf("message = %q, want it to contain %q", problem.Errors[0]["message"], tc.message)
			}
			f.scanLeaks(t, rec)
		})
	}
	if f.initialized(t) {
		t.Error("instance initialized after validation failures, want false")
	}
	for _, table := range []string{"users", "organizations", "organization_memberships", "user_sessions"} {
		if got := f.count(t, table); got != 0 {
			t.Errorf("%s rows = %d after validation failures, want 0", table, got)
		}
	}
	if rows := testaudit.Rows(t, f.pool); len(rows) != 0 {
		t.Errorf("audit rows = %d after validation failures, want 0", len(rows))
	}
}

func TestSetupChecksTheTokenBeforeValidationAndRejectsUnknownFields(t *testing.T) {
	t.Run("wrong token is refused before validation", func(t *testing.T) {
		f := newSetupFixture(t, true, "configured setup token", false, "https://scytale.example.com", nil)
		rec := f.request(http.MethodPost, "/api/v1/instance/setup",
			setupJSON(t, "", "not-an-email", "short", "", "wrong", true), nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 before validation (%s)", rec.Code, rec.Body.String())
		}
		decodeProblemDocument(t, rec, httpapi.CodeForbidden)
		f.scanLeaks(t, rec)
	})

	t.Run("malformed JSON returns 400 without echoing", func(t *testing.T) {
		f := newSetupFixture(t, true, "configured setup token", false, "https://scytale.example.com", nil)
		rec := f.request(http.MethodPost, "/api/v1/instance/setup", `{"name":"`+f.markers.Password, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400 (%s)", rec.Code, rec.Body.String())
		}
		decodeProblemDocument(t, rec, httpapi.CodeBadRequest)
		f.scanLeaks(t, rec)
	})

	t.Run("unknown field is rejected without naming it", func(t *testing.T) {
		f := newSetupFixture(t, true, "configured setup token", false, "https://scytale.example.com", nil)
		body := `{"name":"Ada Lovelace","email":"ada@example.com","password":"` + f.markers.Password +
			`","organization_name":"Acme Corp","bootstrap_token":"configured setup token","unknownField":"` + f.markers.Token + `"}`
		rec := f.request(http.MethodPost, "/api/v1/instance/setup", body, nil)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d, want 422 (%s)", rec.Code, rec.Body.String())
		}
		problem := decodeProblemDocument(t, rec, httpapi.CodeValidationFailed)
		if len(problem.Errors) == 0 || problem.Errors[0]["location"] != "body" || problem.Errors[0]["message"] != "unexpected property" {
			t.Errorf("errors = %v, want unexpected property at body", problem.Errors)
		}
		if strings.Contains(rec.Body.String(), "unknownField") {
			t.Errorf("response echoes the unknown field name: %s", rec.Body.String())
		}
		f.scanLeaks(t, rec)
	})

	t.Run("unsupported content type does not echo it", func(t *testing.T) {
		f := newSetupFixture(t, true, "configured setup token", false, "https://scytale.example.com", nil)
		rec := f.request(http.MethodPost, "/api/v1/instance/setup", `{}`, map[string]string{
			"Content-Type": f.markers.Token + "/x",
		})
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("status = %d, want 415 (%s)", rec.Code, rec.Body.String())
		}
		decodeProblemDocument(t, rec, httpapi.CodeUnsupportedMediaType)
		f.scanLeaks(t, rec)
	})
}

func TestSetupConcurrentSubmissionsHaveOneWinnerAndOneConflict(t *testing.T) {
	f := newSetupFixture(t, true, "configured setup token", false, "https://scytale.example.com", nil)
	bodies := []string{
		setupJSON(t, "Ada Lovelace", "ada@example.com", f.markers.Password, "Acme Corp", "configured setup token", true),
		setupJSON(t, "Grace Hopper", "grace@example.com", f.markers.Password, "Acme Corp", "configured setup token", true),
	}
	start := make(chan struct{})
	recorders := make([]*httptest.ResponseRecorder, 2)
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			recorders[i] = f.request(http.MethodPost, "/api/v1/instance/setup", bodies[i], nil)
		}(i)
	}
	close(start)
	wg.Wait()

	var winner, loser *httptest.ResponseRecorder
	for _, rec := range recorders {
		switch rec.Code {
		case http.StatusOK:
			winner = rec
		case http.StatusConflict:
			loser = rec
		}
	}
	if winner == nil || loser == nil {
		t.Fatalf("statuses = [%d, %d], want exactly one 200 and one 409", recorders[0].Code, recorders[1].Code)
	}
	decodeProblemDocument(t, loser, httpapi.CodeConflict)
	if len(loser.Result().Cookies()) != 0 {
		t.Error("the losing submission set a cookie")
	}
	if len(winner.Result().Cookies()) != 1 {
		t.Fatalf("winner Set-Cookie count = %d, want 1", len(winner.Result().Cookies()))
	}
	cookie := winner.Result().Cookies()[0]
	me := f.request(http.MethodGet, "/api/v1/users/me", "", map[string]string{
		"Cookie": f.cookie + "=" + cookie.Value,
	})
	if me.Code != http.StatusOK {
		t.Fatalf("winner session /users/me = %d, want 200 (%s)", me.Code, me.Body.String())
	}
	for table, want := range map[string]int{
		"users":                         1,
		"organizations":                 1,
		"organization_memberships":      1,
		"organization_membership_roles": 1,
		"user_sessions":                 1,
	} {
		if got := f.count(t, table); got != want {
			t.Errorf("%s rows = %d after the race, want %d", table, got, want)
		}
	}
	if rows := testaudit.Rows(t, f.pool); len(rows) != 2 {
		t.Errorf("audit rows = %d after the race, want 2 (no bad_token failure)", len(rows))
	}
	f.scanLeaks(t, winner)
	f.scanLeaks(t, loser)
}

func TestSetupCrossOriginProtectionCoversTheUnsafeMethod(t *testing.T) {
	t.Run("foreign origin cannot set up", func(t *testing.T) {
		f := newSetupFixture(t, true, "configured setup token", false, "https://scytale.example.com", []string{"http://localhost:5173"})
		rec := f.request(http.MethodPost, "/api/v1/instance/setup", f.validJSON(t), map[string]string{
			"Origin":         "https://evil.example",
			"Sec-Fetch-Site": "cross-site",
		})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (%s)", rec.Code, rec.Body.String())
		}
		decodeProblemDocument(t, rec, httpapi.CodeForbidden)
		if strings.Contains(rec.Body.String(), "evil.example") {
			t.Errorf("response echoes the Origin: %s", rec.Body.String())
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Error("refused cross-origin setup set a cookie")
		}
		if f.initialized(t) {
			t.Error("instance initialized after a cross-origin setup refusal")
		}
		if rows := testaudit.Rows(t, f.pool); len(rows) != 0 {
			t.Errorf("audit rows = %d after a cross-origin refusal, want 0", len(rows))
		}
	})

	for _, tc := range []struct {
		name   string
		origin string
	}{
		{"public URL origin is trusted", "https://scytale.example.com"},
		{"configured trusted origin is trusted", "http://localhost:5173"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSetupFixture(t, true, "configured setup token", false, "https://scytale.example.com", []string{"http://localhost:5173"})
			rec := f.request(http.MethodPost, "/api/v1/instance/setup", f.validJSON(t), map[string]string{
				"Origin":         tc.origin,
				"Sec-Fetch-Site": "cross-site",
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestSetupMapsTheNotConfiguredTokenGuidanceThrough403WithoutRevealingIt(t *testing.T) {
	f := newSetupFixture(t, true, "", false, "https://scytale.example.com", nil)
	rec := f.request(http.MethodPost, "/api/v1/instance/setup", f.validJSON(t), nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 when a required token is not configured (%s)", rec.Code, rec.Body.String())
	}
	problem := decodeProblemDocument(t, rec, httpapi.CodeForbidden)
	for _, fragment := range []string{"not configured", "SCYTALE_BOOTSTRAP_TOKEN"} {
		if strings.Contains(rec.Body.String(), fragment) {
			t.Errorf("403 leaks server configuration (%q): %s", fragment, rec.Body.String())
		}
	}
	if problem.Code != string(httpapi.CodeForbidden) {
		t.Errorf("code = %q, want forbidden", problem.Code)
	}
}
