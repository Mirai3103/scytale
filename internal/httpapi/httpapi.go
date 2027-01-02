// Package httpapi owns HTTP operations, middleware, error mapping and security
// headers.
package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
)

const (
	requestIDHeader  = "X-Request-Id"
	readyCheckBudget = 2 * time.Second
	apiTitle         = "Scytale API"
	apiVersion       = "v1"

	// contentSecurityPolicy allows only same-origin scripts and connections, no
	// inline scripts and no third-party origins. Inline styles stay allowed
	// because UI libraries inject them (ADR-0007).
	contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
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

	// Sessions answers login, logout and session authentication. It is
	// required.
	Sessions Sessions

	// CookieInsecure opts out of the Secure attribute and the __Host- cookie
	// prefix: scytale_session is used when true. The zero value is secure
	// (__Host-scytale_session with Secure), so forgetting this option fails
	// closed.
	CookieInsecure bool

	// PublicURL is the configured public address of the Instance. Its origin
	// is trusted for cross-origin protection.
	PublicURL *url.URL

	// TrustedOrigins are extra origins allowed for cross-origin protection.
	TrustedOrigins []string

	// UI serves the web single-page application for non-API paths. Nil leaves
	// non-API paths to the RFC 9457 fallback.
	UI http.Handler
}

// API is the complete HTTP surface: health endpoints, versioned operations and
// the generated OpenAPI specification.
type API struct {
	huma           huma.API
	handler        http.Handler
	logger         *slog.Logger
	operations     []OperationInfo
	ui             http.Handler
	sessions       Sessions
	cookieInsecure bool
	crossOrigin    *http.CrossOriginProtection
}

// New builds the API and registers every operation.
func New(opts Options) *API {
	if opts.Instance == nil {
		panic("httpapi: Options.Instance is required")
	}
	if opts.Sessions == nil {
		panic("httpapi: Options.Sessions is required")
	}
	if opts.Health == nil {
		opts.Health = NewHealth(nil)
	}
	protection := http.NewCrossOriginProtection()
	if opts.PublicURL != nil {
		origin, err := canonicalOriginFromURL(opts.PublicURL)
		if err != nil {
			panic("httpapi: invalid PublicURL origin")
		}
		if err := protection.AddTrustedOrigin(origin); err != nil {
			panic("httpapi: invalid PublicURL origin")
		}
	}
	for _, rawOrigin := range opts.TrustedOrigins {
		origin, err := parseCanonicalOrigin(rawOrigin)
		if err != nil {
			panic("httpapi: invalid trusted origin")
		}
		if err := protection.AddTrustedOrigin(origin); err != nil {
			panic("httpapi: invalid trusted origin")
		}
	}
	mux := http.NewServeMux()
	api := &API{
		huma:           humago.New(mux, apiConfig()),
		logger:         opts.Logger,
		ui:             opts.UI,
		sessions:       opts.Sessions,
		cookieInsecure: opts.CookieInsecure,
		crossOrigin:    protection,
	}
	mux.HandleFunc("/", api.fallback)
	registerHealth(api, opts.Health)
	registerInstanceStatus(api, opts.Instance, opts.BootstrapTokenRequired)
	registerAuth(api)

	routes := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ServeMux redirects non-canonical paths with an HTML page that repeats
		// the request query, so send them straight to the RFC 9457 fallback.
		if !isCanonicalPath(r.URL.Path) {
			api.fallback(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
	api.handler = api.withRequestObservability(api.withCrossOriginProtection(api.withAuthentication(routes)))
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

type requestInfoKey struct{}

func requestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// requestInfoFromContext returns the request metadata recorded on Audit
// Events. ClientIP is the TCP peer address until trusted proxies are added.
func requestInfoFromContext(ctx context.Context) identity.RequestInfo {
	info, _ := ctx.Value(requestInfoKey{}).(identity.RequestInfo)
	return info
}

// clientIPFromRemoteAddr extracts the TCP peer address from a RemoteAddr
// host:port pair. An unparseable address becomes empty rather than a value.
func clientIPFromRemoteAddr(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return ""
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return ""
	}
	return addr.String()
}

// withCrossOriginProtection rejects cross-origin unsafe methods, including
// login and logout, with the standard RFC 9457 problem. The public URL origin
// and SCYTALE_TRUSTED_ORIGINS are trusted; everything else is refused.
func (a *API) withCrossOriginProtection(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := a.crossOrigin.Check(r); err != nil {
			problem := problemFor(http.StatusForbidden, CodeForbidden, "The request origin is not allowed.")
			problem.RequestID = requestIDFromContext(r.Context())
			writeProblem(w, problem)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// canonicalOriginFromURL returns the lowercase scheme://host origin with an
// explicit default port removed. IPv6 hosts keep their brackets.
func canonicalOriginFromURL(u *url.URL) (string, error) {
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("origin scheme must be http or https")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errors.New("origin host is required")
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	switch {
	case port != "":
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	return scheme + "://" + host, nil
}

// parseCanonicalOrigin validates that raw is an origin and canonicalizes it
// the same way browsers write the Origin header.
func parseCanonicalOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("not an origin")
	}
	return canonicalOriginFromURL(u)
}

// operationFor returns the registered operation matching method and path.
// HTTP HEAD reaches the ServeMux through the GET pattern, so a HEAD request
// without an explicit HEAD operation resolves the GET operation and gets its
// authentication mode.
func (a *API) operationFor(method, requestPath string) (OperationInfo, bool) {
	for _, info := range a.operations {
		if info.Method == method && pathMatches(info.Path, requestPath) {
			return info, true
		}
	}
	if method == http.MethodHead {
		for _, info := range a.operations {
			if info.Method == http.MethodGet && pathMatches(info.Path, requestPath) {
				return info, true
			}
		}
	}
	return OperationInfo{}, false
}

// withAuthentication authenticates operations that are not public before
// their handler runs. Only the web Session cookie authenticates a User; a
// session token presented as Authorization: Bearer is never accepted.
func (a *API) withAuthentication(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info, ok := a.operationFor(r.Method, r.URL.Path)
		if !ok || info.Auth == AuthPublic {
			next.ServeHTTP(w, r)
			return
		}
		cookie, err := r.Cookie(a.sessionCookieName())
		if err != nil || cookie.Value == "" {
			a.writeAuthProblem(w, r, identity.ErrSessionInvalid)
			return
		}
		session, err := a.sessions.Authenticate(r.Context(), cookie.Value)
		if err != nil {
			a.writeAuthProblem(w, r, err)
			return
		}
		ctx := context.WithValue(r.Context(), sessionKey{}, session)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// writeAuthProblem maps an authentication error through the same domain-error
// mapping as operations, so 401 responses look identical everywhere.
func (a *API) writeAuthProblem(w http.ResponseWriter, r *http.Request, err error) {
	mapped := a.mapError(r.Context(), err)
	var problem *Problem
	if errors.As(mapped, &problem) {
		writeProblem(w, problem)
		return
	}
	problem = newProblem(http.StatusInternalServerError)
	problem.RequestID = requestIDFromContext(r.Context())
	writeProblem(w, problem)
}

func (a *API) withRequestObservability(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := newRequestID()
		ctx := context.WithValue(r.Context(), requestIDKey{}, id)
		ctx = context.WithValue(ctx, requestInfoKey{}, identity.RequestInfo{
			RequestID: id,
			ClientIP:  clientIPFromRemoteAddr(r.RemoteAddr),
			UserAgent: r.UserAgent(),
		})
		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		recorder.Header().Set(requestIDHeader, id)
		recorder.Header().Set("X-Content-Type-Options", "nosniff")
		recorder.Header().Set("Referrer-Policy", "no-referrer")
		recorder.Header().Set("Content-Security-Policy", contentSecurityPolicy)
		if isNoStorePath(r.URL.Path) {
			recorder.Header().Set("Cache-Control", "no-store")
		}
		route := a.routeLabel(r.Method, r.URL.Path)

		logRequest := func() {
			if a.logger != nil {
				a.logger.InfoContext(ctx, "request",
					slog.String("request_id", id),
					slog.String("method", r.Method),
					slog.String("route", route),
					slog.Int("status", recorder.status),
					slog.Int64("duration_ms", time.Since(start).Milliseconds()),
				)
			}
		}

		defer func() {
			recovered := recover()
			if recovered == nil {
				logRequest()
				return
			}
			if abort, ok := recovered.(error); ok && errors.Is(abort, http.ErrAbortHandler) {
				panic(http.ErrAbortHandler)
			}
			if a.logger != nil {
				// Never log the panic value: it may contain submitted input.
				a.logger.ErrorContext(ctx, "handler panic",
					slog.String("request_id", id),
					slog.String("method", r.Method),
					slog.String("route", route),
					slog.String("stack", string(debug.Stack())),
				)
			}
			if !recorder.wrote {
				problem := newProblem(http.StatusInternalServerError)
				problem.RequestID = id
				writeProblem(recorder, problem)
				_ = http.NewResponseController(recorder).Flush()
			}
			logRequest()
			panic(http.ErrAbortHandler)
		}()

		if r.ContentLength > maxRequestBodyBytes {
			problem := newProblem(http.StatusRequestEntityTooLarge)
			problem.RequestID = id
			writeProblem(recorder, problem)
			return
		}
		if r.Body != nil {
			// Huma stops reading at maxRequestBodyBytes+1 and reports 413, so the
			// reader allows one byte more than the public limit.
			r.Body = http.MaxBytesReader(recorder, r.Body, maxRequestBodyBytes+humaBodyLimitOverhead)
		}
		next.ServeHTTP(recorder, r.WithContext(ctx))
	})
}

// isNoStorePath reports whether a path belongs to the API or the health
// endpoints. API responses must never be cached; the UI sets its own cache
// headers for index.html and hashed assets.
func isNoStorePath(requestPath string) bool {
	return isAPIPath(requestPath) || requestPath == "/livez" || requestPath == "/readyz"
}

// isAPIPath reports whether requestPath belongs to the API namespace.
func isAPIPath(requestPath string) bool {
	return requestPath == "/api" || strings.HasPrefix(requestPath, "/api/")
}

// isCanonicalPath matches net/http ServeMux path cleaning: a path is canonical
// when it has no empty, "." or ".." segments, keeping a trailing slash.
func isCanonicalPath(requestPath string) bool {
	if requestPath == "" || !strings.HasPrefix(requestPath, "/") {
		return false
	}
	clean := path.Clean(requestPath)
	if strings.HasSuffix(requestPath, "/") && clean != "/" {
		clean += "/"
	}
	return clean == requestPath
}

// routeLabel returns the matched route pattern, or "unmatched". Logs use this
// instead of the raw request path so a marker in a URL path cannot reach logs.
func (a *API) routeLabel(method, requestPath string) string {
	var matched string
	for _, info := range a.operations {
		if !pathMatches(info.Path, requestPath) {
			continue
		}
		if info.Method == method {
			return info.Path
		}
		if matched == "" {
			matched = info.Path
		}
	}
	if matched != "" {
		return matched
	}
	return "unmatched"
}

// pathMatches reports whether requestPath matches an OpenAPI path pattern.
// A "{name}" segment matches exactly one non-empty segment.
func pathMatches(pattern, requestPath string) bool {
	patternSegments := strings.Split(strings.TrimPrefix(pattern, "/"), "/")
	pathSegments := strings.Split(strings.TrimPrefix(requestPath, "/"), "/")
	if len(patternSegments) != len(pathSegments) {
		return false
	}
	for i, segment := range patternSegments {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			if pathSegments[i] == "" {
				return false
			}
			continue
		}
		if segment != pathSegments[i] {
			return false
		}
	}
	return true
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
