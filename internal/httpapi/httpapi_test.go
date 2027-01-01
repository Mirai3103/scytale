package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/httpapi"
	"github.com/Mirai3103/scytale/internal/logging"
)

func TestHealthEndpointsRevealNoDetailAndFollowReadiness(t *testing.T) {
	checkErr := errors.New("database unavailable: secret detail")
	health := httpapi.NewHealth(func(context.Context) error { return checkErr })
	handler := httpapi.NewHandler(logging.New(&bytes.Buffer{}, slog.LevelError), health)

	assertResponse(t, handler, "/livez", http.StatusOK)
	assertResponse(t, handler, "/readyz", http.StatusServiceUnavailable)

	health.MarkReady()
	assertResponse(t, handler, "/readyz", http.StatusServiceUnavailable)

	checkErr = nil
	assertResponse(t, handler, "/readyz", http.StatusOK)

	health.BeginShutdown()
	assertResponse(t, handler, "/readyz", http.StatusServiceUnavailable)
	assertResponse(t, handler, "/livez", http.StatusOK)
}

func TestReadyzStopsCallingCheckAfterShutdownBegins(t *testing.T) {
	calls := 0
	health := httpapi.NewHealth(func(context.Context) error {
		calls++
		return nil
	})
	health.MarkReady()
	handler := httpapi.NewHandler(logging.New(&bytes.Buffer{}, slog.LevelError), health)

	assertResponse(t, handler, "/readyz", http.StatusOK)
	health.BeginShutdown()
	assertResponse(t, handler, "/readyz", http.StatusServiceUnavailable)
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
	handler := httpapi.NewHandler(logging.New(&bytes.Buffer{}, slog.LevelError), health)
	assertResponse(t, handler, "/readyz", http.StatusOK)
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
	handler := httpapi.NewHandler(logging.New(&buf, slog.LevelWarn), health)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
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
	handler := httpapi.NewHandler(logger, health)

	const (
		querySecret  = "QUERY-SECRET-VALUE"
		bodySecret   = "BODY-SECRET-VALUE"
		authSecret   = "AUTH-SECRET-VALUE" //nolint:gosec // test marker, not a real credential
		cookieSecret = "COOKIE-SECRET-VALUE"
	)
	req := httptest.NewRequest(http.MethodGet, "/livez?token="+querySecret, strings.NewReader(bodySecret))
	req.Header.Set("Authorization", "Bearer "+authSecret)
	req.Header.Set("Cookie", "session="+cookieSecret)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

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
	for _, secret := range []string{querySecret, bodySecret, authSecret, cookieSecret, "token=", "?"} {
		if strings.Contains(output, secret) {
			t.Errorf("log output contains %q: %s", secret, output)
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
	if entry["method"] != http.MethodGet || entry["path"] != "/livez" {
		t.Errorf("log method/path = %v/%v, want GET /livez", entry["method"], entry["path"])
	}
	if entry["status"] != float64(http.StatusOK) {
		t.Errorf("log status = %v, want 200", entry["status"])
	}
}

func TestRequestIDIsUniquePerRequest(t *testing.T) {
	var buf bytes.Buffer
	health := httpapi.NewHealth(func(context.Context) error { return nil })
	handler := httpapi.NewHandler(logging.New(&buf, slog.LevelInfo), health)
	seen := make(map[string]struct{})
	for range 3 {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/livez", nil))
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
}
