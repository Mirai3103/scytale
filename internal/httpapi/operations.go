package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/danielgtaylor/huma/v2"
)

const (
	// maxRequestBodyBytes is the largest request body any operation accepts.
	maxRequestBodyBytes int64 = 1 << 20

	// Huma rejects a body once it has read MaxBodyBytes bytes, so allow one
	// byte more and let callers send exactly 1 MiB.
	humaBodyLimitOverhead = 1

	authModeExtension = "x-scytale-auth"

	sessionSecurityScheme = "sessionCookie"
	bearerSecurityScheme  = "bearerToken"
)

// AuthMode declares how an operation authenticates its caller. Every
// operation must pass one to Register.
type AuthMode string

const (
	// AuthPublic allows callers without credentials.
	AuthPublic AuthMode = "public"
	// AuthUser allows only an authenticated User, currently a web User Session.
	AuthUser AuthMode = "user"
	// AuthPrincipal allows any authenticated Principal: a User or a Machine Identity.
	AuthPrincipal AuthMode = "principal"
)

func (m AuthMode) valid() bool {
	switch m {
	case AuthPublic, AuthUser, AuthPrincipal:
		return true
	default:
		return false
	}
}

func (m AuthMode) security() []map[string][]string {
	switch m {
	case AuthPublic:
		return nil
	case AuthUser:
		return []map[string][]string{{sessionSecurityScheme: {}}}
	case AuthPrincipal:
		return []map[string][]string{{sessionSecurityScheme: {}}, {bearerSecurityScheme: {}}}
	default:
		return nil
	}
}

// OperationInfo describes one registered operation and its authentication
// mode. It lets the every-operation suites inspect the whole API.
type OperationInfo struct {
	OperationID string
	Method      string
	Path        string
	Auth        AuthMode
}

// Operations returns every registered operation.
func (a *API) Operations() []OperationInfo {
	return slices.Clone(a.operations)
}

// Register adds one operation to the API. Every operation must state its
// authentication mode, which becomes the x-scytale-auth OpenAPI extension and
// its security requirements. Register panics when the mode is missing or
// invalid, when the operation has no ID, or when the same route is registered
// twice.
//
// Errors returned by the handler are passed through the HTTP error mapper, so
// modules return typed domain errors and only this layer chooses statuses.
func Register[I, O any](
	api *API,
	mode AuthMode,
	op huma.Operation,
	handler func(context.Context, *I) (*O, error),
) {
	register(api, mode, op, true, handler)
}

func register[I, O any](
	api *API,
	mode AuthMode,
	op huma.Operation,
	rejectUnknownQuery bool,
	handler func(context.Context, *I) (*O, error),
) {
	if !mode.valid() {
		panic(fmt.Sprintf("httpapi: operation %q has invalid authentication mode %q", op.OperationID, mode))
	}
	if op.OperationID == "" {
		panic("httpapi: operation requires an OperationID")
	}
	if op.Method == "" || op.Path == "" {
		panic(fmt.Sprintf("httpapi: operation %q requires a method and path", op.OperationID))
	}
	for _, existing := range api.operations {
		if existing.Method == op.Method && existing.Path == op.Path {
			panic(fmt.Sprintf("httpapi: %s %s is already registered", op.Method, op.Path))
		}
	}

	if op.Extensions == nil {
		op.Extensions = map[string]any{}
	}
	op.Extensions[authModeExtension] = string(mode)
	op.Security = mode.security()
	op.MaxBodyBytes = maxRequestBodyBytes + humaBodyLimitOverhead
	op.RejectUnknownQueryParameters = rejectUnknownQuery

	mapped := func(ctx context.Context, in *I) (*O, error) {
		out, err := handler(ctx, in)
		if err != nil {
			return nil, api.mapError(ctx, err)
		}
		return out, nil
	}
	huma.Register(api.huma, op, mapped) //nolint:forbidigo // register is the only place that may register operations
	api.operations = append(api.operations, OperationInfo{
		OperationID: op.OperationID,
		Method:      op.Method,
		Path:        op.Path,
		Auth:        mode,
	})
}

// ValidateAuthModes verifies that every operation in the generated OpenAPI
// document declares a valid authentication mode extension with matching
// security requirements, and that every registered operation is documented.
// Code generation calls it so an undeclared operation fails the build.
func (a *API) ValidateAuthModes() error {
	spec := a.huma.OpenAPI()
	registered := make(map[string]AuthMode, len(a.operations))
	for _, info := range a.operations {
		registered[info.Method+" "+info.Path] = info.Auth
	}

	var problems []string
	documented := make(map[string]struct{})
	paths := make([]string, 0, len(spec.Paths))
	for path := range spec.Paths {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		for _, entry := range pathOperations(spec.Paths[path]) {
			key := entry.method + " " + path
			documented[key] = struct{}{}
			mode, ok := authModeOf(entry.op)
			if !ok {
				problems = append(problems, fmt.Sprintf("%s %s has no valid %s extension", entry.method, path, authModeExtension))
				continue
			}
			if !securityMatches(mode, entry.op.Security) {
				problems = append(problems, fmt.Sprintf("%s %s security requirements do not match %q", entry.method, path, mode))
			}
			if want, ok := registered[key]; ok && want != mode {
				problems = append(problems, fmt.Sprintf("%s %s registers %q but documents %q", entry.method, path, want, mode))
			}
		}
	}
	for _, info := range a.operations {
		if _, ok := documented[info.Method+" "+info.Path]; !ok {
			problems = append(problems, fmt.Sprintf("%s %s (%s) is hidden from the OpenAPI document", info.Method, info.Path, info.OperationID))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return errors.New("operation authentication modes are invalid: " + joinProblems(problems))
	}
	return nil
}

func joinProblems(problems []string) string {
	return strings.Join(problems, "; ")
}

func authModeOf(op *huma.Operation) (AuthMode, bool) {
	raw, ok := op.Extensions[authModeExtension].(string)
	if !ok {
		return "", false
	}
	mode := AuthMode(raw)
	return mode, mode.valid()
}

func securityMatches(mode AuthMode, security []map[string][]string) bool {
	switch mode {
	case AuthPublic:
		return len(security) == 0
	case AuthUser:
		return len(security) == 1 && onlyScheme(security[0], sessionSecurityScheme)
	case AuthPrincipal:
		if len(security) != 2 {
			return false
		}
		return onlyScheme(security[0], sessionSecurityScheme) && onlyScheme(security[1], bearerSecurityScheme)
	default:
		return false
	}
}

func onlyScheme(requirement map[string][]string, scheme string) bool {
	if len(requirement) != 1 {
		return false
	}
	scopes, ok := requirement[scheme]
	return ok && len(scopes) == 0
}

type pathOperation struct {
	method string
	op     *huma.Operation
}

func pathOperations(item *huma.PathItem) []pathOperation {
	if item == nil {
		return nil
	}
	var ops []pathOperation
	for _, candidate := range []pathOperation{
		{http.MethodGet, item.Get},
		{http.MethodPut, item.Put},
		{http.MethodPost, item.Post},
		{http.MethodDelete, item.Delete},
		{http.MethodOptions, item.Options},
		{http.MethodHead, item.Head},
		{http.MethodPatch, item.Patch},
		{http.MethodTrace, item.Trace},
	} {
		if candidate.op != nil {
			ops = append(ops, candidate)
		}
	}
	return ops
}

func apiConfig() huma.Config {
	cfg := huma.DefaultConfig(apiTitle, apiVersion)
	// The OpenAPI document is a committed file, not a route on the server.
	cfg.OpenAPIPath = ""
	cfg.DocsPath = ""
	cfg.SchemasPath = ""
	cfg.CreateHooks = nil
	cfg.Transformers = nil
	cfg.DefaultFormat = "application/json"
	cfg.Formats = map[string]huma.Format{
		"application/json":         jsonFormat(),
		"application/problem+json": jsonFormat(),
	}
	cfg.Components.SecuritySchemes = map[string]*huma.SecurityScheme{
		sessionSecurityScheme: {
			Type:        "apiKey",
			In:          "cookie",
			Name:        "__Host-scytale_session",
			Description: "Web User Session cookie. The name is scytale_session when SCYTALE_COOKIE_SECURE=false.",
		},
		bearerSecurityScheme: {
			Type:         "http",
			Scheme:       "bearer",
			BearerFormat: "opaque",
			Description:  "Machine Identity Access Token.",
		},
	}
	return cfg
}

// jsonFormat is Huma's JSON format with unknown fields and trailing data
// rejected.
func jsonFormat() huma.Format {
	return huma.Format{
		Marshal: func(w io.Writer, v any) error {
			enc := json.NewEncoder(w)
			enc.SetEscapeHTML(false)
			return enc.Encode(v)
		},
		Unmarshal: func(data []byte, v any) error {
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.DisallowUnknownFields()
			if err := dec.Decode(v); err != nil {
				return err
			}
			if _, err := dec.Token(); !errors.Is(err, io.EOF) {
				return errors.New("unexpected data after JSON value")
			}
			return nil
		},
	}
}

type healthOutput struct {
	Status int
}

func registerHealth(api *API, health *Health) {
	// Health endpoints are probed with arbitrary query strings by orchestrators,
	// so they tolerate unknown query parameters.
	register[struct{}, healthOutput](api, AuthPublic, huma.Operation{
		OperationID:   "getLivez",
		Method:        http.MethodGet,
		Path:          "/livez",
		Summary:       "Report that the process is alive",
		Tags:          []string{"health"},
		DefaultStatus: http.StatusOK,
	}, false, func(context.Context, *struct{}) (*healthOutput, error) {
		return &healthOutput{Status: http.StatusOK}, nil
	})

	register[struct{}, healthOutput](api, AuthPublic, huma.Operation{
		OperationID:   "getReadyz",
		Method:        http.MethodGet,
		Path:          "/readyz",
		Summary:       "Report whether the process can serve requests",
		Tags:          []string{"health"},
		DefaultStatus: http.StatusOK,
	}, false, func(ctx context.Context, _ *struct{}) (*healthOutput, error) {
		checkCtx, cancel := context.WithTimeout(ctx, readyCheckBudget)
		defer cancel()
		ready, err := health.Ready(checkCtx)
		if err != nil && api.logger != nil {
			api.logger.WarnContext(ctx, "readiness check failed",
				slog.String("request_id", requestIDFromContext(ctx)),
				slog.String("error", err.Error()),
			)
		}
		if ready {
			return &healthOutput{Status: http.StatusOK}, nil
		}
		return &healthOutput{Status: http.StatusServiceUnavailable}, nil
	})
}

type instanceStatusBody struct {
	Initialized            bool `json:"initialized" doc:"Whether the Instance has been claimed."`
	BootstrapTokenRequired bool `json:"bootstrap_token_required" doc:"Whether browser setup requires a bootstrap token."`
}

type instanceStatusOutput struct {
	Body instanceStatusBody
}

func registerInstanceStatus(api *API, instance InstanceState, bootstrapTokenRequired bool) {
	Register[struct{}, instanceStatusOutput](api, AuthPublic, huma.Operation{
		OperationID: "getInstanceStatus",
		Method:      http.MethodGet,
		Path:        "/api/v1/instance/status",
		Summary:     "Read whether the Instance is initialized and whether browser setup requires a bootstrap token",
		Tags:        []string{"instance"},
	}, func(ctx context.Context, _ *struct{}) (*instanceStatusOutput, error) {
		initialized, err := instance.Initialized(ctx)
		if err != nil {
			return nil, err
		}
		return &instanceStatusOutput{Body: instanceStatusBody{
			Initialized:            initialized,
			BootstrapTokenRequired: bootstrapTokenRequired,
		}}, nil
	})
}
