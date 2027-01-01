// Package httpapi owns HTTP operations, middleware, error mapping and security
// headers.
package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"
)

const (
	requestIDHeader  = "X-Request-Id"
	readyCheckBudget = 2 * time.Second
)

// Health tracks startup, shutdown and the live dependency check behind
// /readyz. /livez always succeeds while the process is running.
type Health struct {
	check        func(context.Context) error
	ready        atomic.Bool
	shuttingDown atomic.Bool
}

// NewHealth creates a health state that starts not ready. check reports
// whether the database and schema are usable; it is called on every /readyz
// request while ready.
func NewHealth(check func(context.Context) error) *Health {
	return &Health{check: check}
}

// MarkReady reports that startup (including migrations) completed.
func (h *Health) MarkReady() {
	h.ready.Store(true)
}

// BeginShutdown makes /readyz fail immediately while the server drains.
func (h *Health) BeginShutdown() {
	h.shuttingDown.Store(true)
}

// Ready reports whether startup finished, shutdown has not begun, and check
// succeeds.
func (h *Health) Ready(ctx context.Context) bool {
	if h.shuttingDown.Load() || !h.ready.Load() {
		return false
	}
	if h.check == nil {
		return true
	}
	return h.check(ctx) == nil
}

// NewHandler returns the public HTTP handler for the server.
func NewHandler(logger *slog.Logger, health *Health) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), readyCheckBudget)
		defer cancel()
		if health.Ready(ctx) {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	return withRequestObservability(logger, mux)
}

func withRequestObservability(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := newRequestID()
		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		recorder.Header().Set(requestIDHeader, id)
		recorder.Header().Set("Cache-Control", "no-store")

		next.ServeHTTP(recorder, r)

		if logger != nil {
			logger.Info("request",
				slog.String("request_id", id),
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.Int("status", recorder.status),
				slog.Int64("duration_ms", time.Since(start).Milliseconds()),
			)
		}
	})
}

func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (s *statusRecorder) WriteHeader(status int) {
	if s.wrote {
		return
	}
	s.status = status
	s.wrote = true
	s.ResponseWriter.WriteHeader(status)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	if !s.wrote {
		s.WriteHeader(http.StatusOK)
	}
	return s.ResponseWriter.Write(p)
}

func (s *statusRecorder) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}
