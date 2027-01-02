package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/httpapi"
	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/logging"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/Mirai3103/scytale/internal/testleak"
)

type staticInstanceState struct {
	initialized bool
	err         error
}

type staticSessions struct{}

func (staticSessions) Login(context.Context, identity.LoginInput) (identity.LoginResult, error) {
	return identity.LoginResult{}, identity.ErrInvalidCredentials
}

func (staticSessions) Logout(context.Context, identity.LogoutInput) error {
	return nil
}

func (staticSessions) Authenticate(_ context.Context, token string) (identity.Session, error) {
	if token == "" {
		return identity.Session{}, identity.ErrSessionInvalid
	}
	return identity.Session{
		ID: "0192f3a4-5b6c-7d8e-9f00-112233445566",
		User: identity.User{
			ID:              "0192f3a4-5b6c-7d8e-9f00-112233445566",
			Name:            "Test User",
			Email:           "test@example.com",
			IsInstanceAdmin: true,
		},
	}, nil
}

func (s staticInstanceState) Initialized(context.Context) (bool, error) {
	return s.initialized, s.err
}

// staticOrganizations is the Organization read stub for HTTP tests that do not
// exercise the Organization API.
type staticOrganizations struct{}

func (staticOrganizations) ListUserOrganizations(context.Context, string) ([]tenancy.Organization, error) {
	return []tenancy.Organization{}, nil
}

func (staticOrganizations) GetUserOrganization(context.Context, string, string) (tenancy.Organization, error) {
	return tenancy.Organization{}, tenancy.ErrOrganizationNotFound
}

func discardLogger() *slog.Logger {
	return logging.New(io.Discard, slog.LevelError)
}

func TestHealthEndpointsRevealNoDetailAndFollowReadiness(t *testing.T) {
	checkErr := errors.New("database unavailable: secret detail")
	health := httpapi.NewHealth(func(context.Context) error { return checkErr })
	api := httpapi.New(httpapi.Options{Organizations: staticOrganizations{}, Sessions: staticSessions{}, Logger: discardLogger(), Health: health, Instance: staticInstanceState{}})

	assertResponse(t, api, "/livez", http.StatusOK)
	assertResponse(t, api, "/readyz", http.StatusServiceUnavailable)

	health.MarkReady()
	assertResponse(t, api, "/readyz", http.StatusServiceUnavailable)

	checkErr = nil
	assertResponse(t, api, "/readyz", http.StatusOK)

	health.BeginShutdown()
	assertResponse(t, api, "/readyz", http.StatusServiceUnavailable)
	assertResponse(t, api, "/livez", http.StatusOK)
}

func TestReadyzStopsCallingCheckAfterShutdownBegins(t *testing.T) {
	calls := 0
	health := httpapi.NewHealth(func(context.Context) error {
		calls++
		return nil
	})
	health.MarkReady()
	api := httpapi.New(httpapi.Options{Organizations: staticOrganizations{}, Sessions: staticSessions{}, Logger: discardLogger(), Health: health, Instance: staticInstanceState{}})

	assertResponse(t, api, "/readyz", http.StatusOK)
	health.BeginShutdown()
	assertResponse(t, api, "/readyz", http.StatusServiceUnavailable)
	if calls != 1 {
		t.Errorf("check calls = %d, want 1 (shutdown must short-circuit readiness)", calls)
	}
}

func TestReadyzPassesBoundedContextToCheck(t *testing.T) {
	var hasDeadline bool
	health := httpapi.NewHealth(func(ctx context.Context) error {
		_, hasDeadline = ctx.Deadline()
		return nil
	})
	health.MarkReady()
	api := httpapi.New(httpapi.Options{Organizations: staticOrganizations{}, Sessions: staticSessions{}, Logger: discardLogger(), Health: health, Instance: staticInstanceState{}})
	assertResponse(t, api, "/readyz", http.StatusOK)
	if !hasDeadline {
		t.Error("readiness check context had no deadline")
	}
}

func TestReadyzLogsFailureCauseButResponseBodyStaysEmpty(t *testing.T) {
	var buf bytes.Buffer
	health := httpapi.NewHealth(func(context.Context) error {
		return errors.New("database unavailable: backend detail")
	})
	health.MarkReady()
	api := httpapi.New(httpapi.Options{Organizations: staticOrganizations{},
		Sessions: staticSessions{},
		Logger:   logging.New(&buf, slog.LevelWarn),
		Health:   health,
		Instance: staticInstanceState{},
	})

	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("body = %q, want no detail", rec.Body.String())
	}
	output := buf.String()
	if !strings.Contains(output, "backend detail") {
		t.Errorf("log output = %q, want readiness failure cause", output)
	}
	if !strings.Contains(output, "readiness check failed") {
		t.Errorf("log output = %q, want readiness log message", output)
	}
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line is not JSON: %v (%s)", err, line)
		}
	}
}

func TestRequestLogsAreJSONWithRequestIDAndNoSecrets(t *testing.T) {
	var buf bytes.Buffer
	logger := logging.New(&buf, slog.LevelInfo)
	health := httpapi.NewHealth(func(context.Context) error { return nil })
	api := httpapi.New(httpapi.Options{Organizations: staticOrganizations{}, Sessions: staticSessions{}, Logger: logger, Health: health, Instance: staticInstanceState{}})

	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	req := httptest.NewRequest(http.MethodGet, "/livez?token="+markers.Token, strings.NewReader(markers.Password))
	req.Header.Set("Authorization", "Bearer "+markers.Key)
	req.Header.Set("Cookie", "session="+markers.Password)
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("health body = %q, want no detail", rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	requestID := rec.Header().Get("X-Request-Id")
	if requestID == "" {
		t.Fatal("missing X-Request-Id response header")
	}

	output := buf.String()
	checker.Check(t, "log output", output)
	for _, fragment := range []string{"token=", "?"} {
		if strings.Contains(output, fragment) {
			t.Errorf("log output contains %q: %s", fragment, output)
		}
	}
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) != 1 {
		t.Fatalf("log lines = %d, want 1: %s", len(lines), output)
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("log line is not JSON: %v (%s)", err, lines[0])
	}
	if entry["request_id"] != requestID {
		t.Errorf("log request_id = %v, want %s", entry["request_id"], requestID)
	}
	if entry["method"] != http.MethodGet || entry["route"] != "/livez" {
		t.Errorf("log method/route = %v/%v, want GET /livez", entry["method"], entry["route"])
	}
	if entry["status"] != float64(http.StatusOK) {
		t.Errorf("log status = %v, want 200", entry["status"])
	}
}

func TestRequestIDIsUniquePerRequest(t *testing.T) {
	api := httpapi.New(httpapi.Options{Organizations: staticOrganizations{}, Sessions: staticSessions{}, Logger: discardLogger(), Instance: staticInstanceState{}})
	seen := make(map[string]struct{})
	for range 3 {
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/livez", nil))
		id := rec.Header().Get("X-Request-Id")
		if id == "" {
			t.Fatal("missing request ID")
		}
		if _, duplicate := seen[id]; duplicate {
			t.Fatalf("duplicate request ID %q", id)
		}
		seen[id] = struct{}{}
	}
}

func TestInstanceStatusReturnsOnlyInitializedAndBootstrapTokenRequired(t *testing.T) {
	tests := []struct {
		name          string
		initialized   bool
		bootstrapNeed bool
	}{
		{"fresh loopback", false, false},
		{"fresh remote", false, true},
		{"claimed loopback", true, false},
		{"claimed remote", true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := httpapi.New(httpapi.Options{Organizations: staticOrganizations{},
				Sessions:               staticSessions{},
				Logger:                 discardLogger(),
				Instance:               staticInstanceState{initialized: tc.initialized},
				BootstrapTokenRequired: tc.bootstrapNeed,
			})
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/instance/status", nil))

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
				t.Errorf("Content-Type = %q, want application/json", got)
			}
			if rec.Header().Get("X-Request-Id") == "" {
				t.Error("missing X-Request-Id header")
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("response is not JSON: %v (%s)", err, rec.Body.String())
			}
			if len(body) != 2 {
				t.Fatalf("response keys = %v, want only initialized and bootstrap_token_required", body)
			}
			if body["initialized"] != tc.initialized {
				t.Errorf("initialized = %v, want %v", body["initialized"], tc.initialized)
			}
			if body["bootstrap_token_required"] != tc.bootstrapNeed {
				t.Errorf("bootstrap_token_required = %v, want %v", body["bootstrap_token_required"], tc.bootstrapNeed)
			}
		})
	}
}

func TestInstanceStatusMapsTypedDomainErrorTo503(t *testing.T) {
	api := httpapi.New(httpapi.Options{Organizations: staticOrganizations{},
		Sessions: staticSessions{},
		Logger:   discardLogger(),
		Instance: staticInstanceState{err: identity.ErrInstanceStateMissing},
	})
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/instance/status", nil))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (%s)", rec.Code, rec.Body.String())
	}
	problem := decodeProblem(t, rec)
	if problem.Code != httpapi.CodeServiceUnavailable {
		t.Errorf("code = %q, want %q", problem.Code, httpapi.CodeServiceUnavailable)
	}
	if problem.Status != http.StatusServiceUnavailable {
		t.Errorf("problem status = %d, want 503", problem.Status)
	}
	if problem.RequestID != rec.Header().Get("X-Request-Id") {
		t.Errorf("request_id = %q, want %q", problem.RequestID, rec.Header().Get("X-Request-Id"))
	}
	if strings.Contains(rec.Body.String(), "instance state is missing") {
		t.Errorf("response leaks the domain error text: %s", rec.Body.String())
	}
}

func TestUnmappedOperationErrorIsLoggedButNotReturned(t *testing.T) {
	var logs bytes.Buffer
	api := httpapi.New(httpapi.Options{Organizations: staticOrganizations{},
		Sessions: staticSessions{},
		Logger:   logging.New(&logs, slog.LevelError),
		Instance: staticInstanceState{err: errors.New("database exploded: secret backend detail")},
	})
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/instance/status", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 (%s)", rec.Code, rec.Body.String())
	}
	problem := decodeProblem(t, rec)
	if problem.Code != httpapi.CodeInternal {
		t.Errorf("code = %q, want %q", problem.Code, httpapi.CodeInternal)
	}
	if strings.Contains(rec.Body.String(), "secret backend detail") {
		t.Errorf("response leaks the internal error: %s", rec.Body.String())
	}
	if !strings.Contains(logs.String(), "secret backend detail") {
		t.Errorf("logs = %q, want the internal error cause", logs.String())
	}
	if !strings.Contains(logs.String(), rec.Header().Get("X-Request-Id")) {
		t.Errorf("logs = %q, want the request ID", logs.String())
	}
}

func assertResponse(t *testing.T, handler http.Handler, path string, wantStatus int) {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if rec.Code != wantStatus {
		t.Errorf("GET %s status = %d, want %d", path, rec.Code, wantStatus)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("GET %s body = %q, want no detail", path, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("GET %s Cache-Control = %q, want no-store", path, got)
	}
}

func decodeProblem(t *testing.T, rec *httptest.ResponseRecorder) httpapi.Problem {
	t.Helper()
	if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	var problem httpapi.Problem
	if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
		t.Fatalf("error body is not a problem document: %v (%s)", err, rec.Body.String())
	}
	return problem
}
