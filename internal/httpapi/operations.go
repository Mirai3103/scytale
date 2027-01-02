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
	"time"

	"github.com/Mirai3103/scytale/internal/authz"
	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/Mirai3103/scytale/internal/tenancy"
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

	secureSessionCookieName = "__Host-scytale_session"
	plainSessionCookieName  = "scytale_session"
)

// Organizations is the Organization read surface the HTTP API needs from
// tenancy. ListOrganizations returns only Organizations where the Principal
// holds an Organization Membership; GetOrganization returns
// ErrOrganizationNotFound for a missing or foreign Organization.
type Organizations interface {
	ListOrganizations(ctx context.Context, principal authz.Principal) ([]tenancy.Organization, error)
	GetOrganization(ctx context.Context, principal authz.Principal, organizationID string) (tenancy.Organization, error)
}

// Sessions is the authentication surface the HTTP API needs from identity.
// Operations declare their authentication mode; the middleware authenticates
// before the handler runs and stores the Session in the request context.
type Sessions interface {
	Login(ctx context.Context, in identity.LoginInput) (identity.LoginResult, error)
	Logout(ctx context.Context, in identity.LogoutInput) error
	Authenticate(ctx context.Context, token string) (identity.Session, error)
	Setup(ctx context.Context, in identity.SetupInput) (identity.SetupResult, error)
}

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
			Type: "apiKey",
			In:   "cookie",
			Name: secureSessionCookieName,
			Description: "Web User Session cookie. The name is " + plainSessionCookieName +
				" when SCYTALE_COOKIE_SECURE=false.",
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

type loginBody struct {
	Email    string `json:"email" maxLength:"254" doc:"Email address; matched regardless of case and surrounding spaces."`
	Password string `json:"password" doc:"Password, never trimmed."`
}

type loginInput struct {
	Body loginBody
}

type userBody struct {
	ID              string `json:"id" doc:"User ID."`
	Name            string `json:"name" doc:"Display name."`
	Email           string `json:"email" doc:"Normalized email address."`
	IsInstanceAdmin bool   `json:"is_instance_admin" doc:"Whether the User is an Instance Admin."`
}

func userBodyFrom(user identity.User) userBody {
	return userBody{
		ID:              user.ID,
		Name:            user.Name,
		Email:           user.Email,
		IsInstanceAdmin: user.IsInstanceAdmin,
	}
}

type loginOutput struct {
	SetCookie http.Cookie `header:"Set-Cookie"`
	Body      userBody
}

type logoutOutput struct {
	SetCookie http.Cookie `header:"Set-Cookie"`
}

type usersMeOutput struct {
	Body userBody
}

type sessionKey struct{}

func sessionFromContext(ctx context.Context) (identity.Session, bool) {
	session, ok := ctx.Value(sessionKey{}).(identity.Session)
	return session, ok
}

func (a *API) sessionCookieName() string {
	if a.cookieInsecure {
		return plainSessionCookieName
	}
	return secureSessionCookieName
}

func (a *API) newSessionCookie(value string, expiresAt time.Time, maxAge int) http.Cookie {
	//nolint:gosec // Secure is on unless CookieInsecure was explicitly set; HttpOnly and SameSite are always set.
	return http.Cookie{
		Name:     a.sessionCookieName(),
		Value:    value,
		Path:     "/",
		Expires:  expiresAt.UTC(),
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   !a.cookieInsecure,
		SameSite: http.SameSiteLaxMode,
	}
}

func (a *API) sessionCookie(token string, expiresAt time.Time, maxAge int) http.Cookie {
	if maxAge < 1 {
		maxAge = 1
	}
	return a.newSessionCookie(token, expiresAt, maxAge)
}

func (a *API) clearSessionCookie() http.Cookie {
	return a.newSessionCookie("", time.Unix(0, 0).UTC(), -1)
}

// registerAuth registers sign-in, sign-out and "who am I". The session token
// is returned only as an HttpOnly cookie, never in a JSON body.
func registerAuth(api *API) {
	Register[loginInput, loginOutput](api, AuthPublic, huma.Operation{
		OperationID:   "login",
		Method:        http.MethodPost,
		Path:          "/api/v1/auth/login",
		Summary:       "Sign in with email and password and start a web User Session",
		Tags:          []string{"auth"},
		DefaultStatus: http.StatusOK,
	}, func(ctx context.Context, in *loginInput) (*loginOutput, error) {
		result, err := api.sessions.Login(ctx, identity.LoginInput{
			Email:       in.Body.Email,
			Password:    redact.New(in.Body.Password),
			RequestInfo: requestInfoFromContext(ctx),
		})
		if err != nil {
			return nil, err
		}
		return &loginOutput{
			SetCookie: api.sessionCookie(result.Token.Reveal(), result.ExpiresAt, result.MaxAge),
			Body:      userBodyFrom(result.User),
		}, nil
	})

	Register[struct{}, logoutOutput](api, AuthUser, huma.Operation{
		OperationID:   "logout",
		Method:        http.MethodPost,
		Path:          "/api/v1/auth/logout",
		Summary:       "End the current User Session",
		Tags:          []string{"auth"},
		DefaultStatus: http.StatusNoContent,
	}, func(ctx context.Context, _ *struct{}) (*logoutOutput, error) {
		session, ok := sessionFromContext(ctx)
		if !ok {
			return nil, identity.ErrSessionInvalid
		}
		if err := api.sessions.Logout(ctx, identity.LogoutInput{
			Session:     session,
			RequestInfo: requestInfoFromContext(ctx),
		}); err != nil {
			return nil, err
		}
		return &logoutOutput{SetCookie: api.clearSessionCookie()}, nil
	})

	Register[struct{}, usersMeOutput](api, AuthUser, huma.Operation{
		OperationID: "getCurrentUser",
		Method:      http.MethodGet,
		Path:        "/api/v1/users/me",
		Summary:     "Read the signed-in User's own ID, name, email and Instance Admin flag",
		Tags:        []string{"users"},
	}, func(ctx context.Context, _ *struct{}) (*usersMeOutput, error) {
		session, ok := sessionFromContext(ctx)
		if !ok {
			return nil, identity.ErrSessionInvalid
		}
		return &usersMeOutput{Body: userBodyFrom(session.User)}, nil
	})
}

type organizationBody struct {
	ID   string `json:"id" doc:"Organization ID."`
	Slug string `json:"slug" doc:"Organization slug."`
	Name string `json:"name" doc:"Organization name."`
}

func organizationBodyFrom(organization tenancy.Organization) organizationBody {
	return organizationBody{ID: organization.ID, Slug: organization.Slug, Name: organization.Name}
}

type listOrganizationsOutput struct {
	Body []organizationBody `nullable:"false"`
}

type getOrganizationInput struct {
	OrganizationID string `path:"organization_id" doc:"Organization ID."`
}

type getOrganizationOutput struct {
	Body organizationBody
}

// principalFromSession builds the Principal for an authenticated web User
// Session. Machine Identity principals arrive with their own authentication in
// milestone 3.
func principalFromSession(session identity.Session) authz.Principal {
	return authz.Principal{Kind: authz.KindUser, ID: session.User.ID}
}

// registerOrganizations registers the Organization reads. Both return only
// Organizations where the Principal holds an Organization Membership; list
// results are ordered by slug and are complete, not paginated. Reads are not
// audited.
func registerOrganizations(api *API, organizations Organizations) {
	Register[struct{}, listOrganizationsOutput](api, AuthPrincipal, huma.Operation{
		OperationID: "listOrganizations",
		Method:      http.MethodGet,
		Path:        "/api/v1/organizations",
		Summary:     "List the Organizations where the Principal holds an Organization Membership",
		Description: "Returns only Organizations where the Principal holds an Organization Membership, ordered by slug. The list is complete and not paginated.",
		Tags:        []string{"organizations"},
	}, func(ctx context.Context, _ *struct{}) (*listOrganizationsOutput, error) {
		session, ok := sessionFromContext(ctx)
		if !ok {
			return nil, identity.ErrSessionInvalid
		}
		listed, err := organizations.ListOrganizations(ctx, principalFromSession(session))
		if err != nil {
			return nil, err
		}
		body := make([]organizationBody, 0, len(listed))
		for _, organization := range listed {
			body = append(body, organizationBodyFrom(organization))
		}
		return &listOrganizationsOutput{Body: body}, nil
	})

	Register[getOrganizationInput, getOrganizationOutput](api, AuthPrincipal, huma.Operation{
		OperationID: "getOrganization",
		Method:      http.MethodGet,
		Path:        "/api/v1/organizations/{organization_id}",
		Summary:     "Read one Organization where the Principal holds an Organization Membership",
		Tags:        []string{"organizations"},
	}, func(ctx context.Context, in *getOrganizationInput) (*getOrganizationOutput, error) {
		session, ok := sessionFromContext(ctx)
		if !ok {
			return nil, identity.ErrSessionInvalid
		}
		organization, err := organizations.GetOrganization(ctx, principalFromSession(session), in.OrganizationID)
		if err != nil {
			return nil, err
		}
		return &getOrganizationOutput{Body: organizationBodyFrom(organization)}, nil
	})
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
