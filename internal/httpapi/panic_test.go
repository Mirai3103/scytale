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
	"github.com/Mirai3103/scytale/internal/testleak"
	"github.com/danielgtaylor/huma/v2"
)

func TestHandlerPanicReturnsGenericProblemAndLogsWithoutPanicValue(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	var logs bytes.Buffer
	api := httpapi.New(httpapi.Options{Organizations: staticOrganizations{},
		Sessions: staticSessions{},
		Logger:   logging.New(&logs, slog.LevelInfo),
		Instance: staticInstanceState{},
	})
	httpapi.Register[struct{}, probeOutput](api, httpapi.AuthPublic, huma.Operation{
		OperationID: "panicProbe",
		Method:      http.MethodGet,
		Path:        "/api/v1/panic",
	}, func(context.Context, *struct{}) (*probeOutput, error) {
		panic(markers.Password)
	})

	rec := httptest.NewRecorder()
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/panic", nil))
	}()

	if abort, ok := recovered.(error); !ok || !errors.Is(abort, http.ErrAbortHandler) {
		t.Fatalf("recovered = %v, want http.ErrAbortHandler", recovered)
	}
	problem := decodeProblemDocument(t, rec, httpapi.CodeInternal)
	if len(problem.Errors) != 0 {
		t.Errorf("errors = %v, want empty", problem.Errors)
	}
	checker.Check(t, "response body", rec.Body.String())
	checker.Check(t, "logs", logs.String())

	requestID := rec.Header().Get("X-Request-Id")
	var panicEntry, requestEntry map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line is not JSON: %v (%s)", err, line)
		}
		switch entry["msg"] {
		case "handler panic":
			panicEntry = entry
		case "request":
			requestEntry = entry
		}
	}
	if panicEntry == nil {
		t.Fatal("missing handler panic log entry")
	}
	if panicEntry["request_id"] != requestID {
		t.Errorf("panic log request_id = %v, want %s", panicEntry["request_id"], requestID)
	}
	if stack, _ := panicEntry["stack"].(string); stack == "" {
		t.Error("panic log has no stack")
	}
	if requestEntry == nil {
		t.Fatal("missing request log entry after panic")
	}
	if requestEntry["request_id"] != requestID {
		t.Errorf("request log request_id = %v, want %s", requestEntry["request_id"], requestID)
	}
	if requestEntry["route"] != "/api/v1/panic" {
		t.Errorf("request log route = %v, want /api/v1/panic", requestEntry["route"])
	}
	if requestEntry["status"] != float64(http.StatusInternalServerError) {
		t.Errorf("request log status = %v, want 500", requestEntry["status"])
	}
}
