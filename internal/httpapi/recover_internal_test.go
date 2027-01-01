package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/logging"
	"github.com/Mirai3103/scytale/internal/testleak"
)

func TestPanicAfterWriteReRaisesAbortHandlerAndLogsNoPanicValue(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	var logs bytes.Buffer
	api := &API{logger: logging.New(&logs, slog.LevelInfo)}
	handler := api.withRequestObservability(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
		panic(markers.Key)
	}))

	rec := httptest.NewRecorder()
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/already-written", nil))
	}()

	if abort, ok := recovered.(error); !ok || !errors.Is(abort, http.ErrAbortHandler) {
		t.Fatalf("recovered = %v, want http.ErrAbortHandler", recovered)
	}
	if rec.Code != http.StatusNoContent {
		t.Errorf("status = %d, want 204 (the already-written status is kept)", rec.Code)
	}
	checker.Check(t, "response body", rec.Body.String())
	checker.Check(t, "logs", logs.String())

	var sawPanic, sawRequest bool
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line is not JSON: %v (%s)", err, line)
		}
		switch entry["msg"] {
		case "handler panic":
			sawPanic = true
			if entry["request_id"] == "" || entry["stack"] == "" {
				t.Errorf("handler panic log = %v, want request_id and stack", entry)
			}
		case "request":
			sawRequest = true
		}
	}
	if !sawPanic {
		t.Error("missing handler panic log entry")
	}
	if !sawRequest {
		t.Error("missing request log entry")
	}
}
