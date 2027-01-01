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

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
)

const (
	requestIDHeader  = "X-Request-Id"
	readyCheckBudget = 2 * time.Second
	apiTitle         = "Scytale API"
	apiVersion       = "v1"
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
// succeeds. A failing check returns its error so callers can log the cause
// without exposing it in an HTTP response.
func (h *Health) Ready(ctx context.Context) (bool, error) {
	if h.shuttingDown.Load() || !h.ready.Load() {
		return false, nil
	}
	if h.check == nil {
		return true, nil
	}
	if err := h.check(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// InstanceState reports whether the stored Instance has been claimed.
type InstanceState interface {
	Initialized(ctx context.Context) (bool, error)
}

// Options configures the public HTTP API.
type Options struct {
	// Logger receives request logs and internal error logs. Nil disables logging.
	Logger *slog.Logger

	// Health answers /livez and /readyz. Nil creates a health state that is
	// never ready.
	Health *Health

	// Instance answers the stored Instance state for /api/v1/instance/status.
	// It is required.
	Instance InstanceState

	// BootstrapTokenRequired reports whether browser setup requires a
	// bootstrap token under the current configuration.
	BootstrapTokenRequired bool
}

// API is the complete HTTP surface: health endpoints, versioned operations and
// the generated OpenAPI specification.
type API struct {
	huma       huma.API
	handler    http.Handler
	logger     *slog.Logger
	operations []OperationInfo
}

// New builds the API and registers every operation.
func New(opts Options) *API {
	if opts.Instance == nil {
		panic("httpapi: Options.Instance is required")
	}
	if opts.Health == nil {
		opts.Health = NewHealth(nil)
	}
	mux := http.NewServeMux()
	api := &API{
		huma:   humago.New(mux, apiConfig()),
		logger: opts.Logger,
	}
	mux.HandleFunc("/", api.fallback)
	registerHealth(api, opts.Health)
	registerInstanceStatus(api, opts.Instance, opts.BootstrapTokenRequired)
	api.handler = withRequestObservability(opts.Logger, mux)
	return api
}

// ServeHTTP implements http.Handler.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.handler.ServeHTTP(w, r)
}

// OpenAPI returns the generated OpenAPI document.
func (a *API) OpenAPI() *huma.OpenAPI {
	return a.huma.OpenAPI()
}

type requestIDKey struct{}

func requestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

func withRequestObservability(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := newRequestID()
		ctx := context.WithValue(r.Context(), requestIDKey{}, id)
		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		recorder.Header().Set(requestIDHeader, id)
		recorder.Header().Set("Cache-Control", "no-store")

		next.ServeHTTP(recorder, r.WithContext(ctx))

		if logger != nil {
			logger.InfoContext(ctx, "request",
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
