package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/httpapi"
	"github.com/Mirai3103/scytale/internal/logging"
	"github.com/Mirai3103/scytale/internal/testleak"
	"github.com/danielgtaylor/huma/v2"
)

type probeBody struct {
	Name  string `json:"name" minLength:"3" maxLength:"16"`
	Count int    `json:"count" minimum:"1" maximum:"5"`
	Blob  string `json:"blob,omitempty"`
	Email string `json:"email,omitempty" format:"email"`
	Small int8   `json:"small,omitempty"`
	Score int    `json:"score,omitempty" minimum:"100" maximum:"200"`
}

type probeInput struct {
	Body probeBody
}

type probeResult struct {
	OK bool `json:"ok"`
}

type probeOutput struct {
	Body probeResult
}

func registerProbe(t *testing.T, api *httpapi.API) {
	t.Helper()
	httpapi.Register[probeInput, probeOutput](api, httpapi.AuthPublic, huma.Operation{
		OperationID: "probe",
		Method:      http.MethodPost,
		Path:        "/api/v1/probe",
		Summary:     "Test-only validation target",
	}, func(_ context.Context, input *probeInput) (*probeOutput, error) {
		if input.Body.Name == "internal" {
			return nil, errors.New("internal probe failure: secret backend detail")
		}
		return &probeOutput{Body: probeResult{OK: true}}, nil
	})
}

func newProbeAPI(t *testing.T, logs *bytes.Buffer) *httpapi.API {
	t.Helper()
	logger := discardLogger()
	if logs != nil {
		logger = logging.New(logs, slog.LevelInfo)
	}
	api := newTestAPI(func(opts *httpapi.Options) {
		opts.Logger = logger
		opts.BootstrapTokenRequired = true
	})
	registerProbe(t, api)
	return api
}

func registerTemplatedProbe(t *testing.T, api *httpapi.API) {
	t.Helper()
	httpapi.Register[struct{}, probeOutput](api, httpapi.AuthUser, huma.Operation{
		OperationID: "getTemplatedProbe",
		Method:      http.MethodGet,
		Path:        "/api/v1/probe/{probe_id}",
	}, func(context.Context, *struct{}) (*probeOutput, error) {
		return &probeOutput{Body: probeResult{OK: true}}, nil
	})
}

func TestUnknownRoutesAndMethodsReturnRFC9457Problems(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		path       string
		wantStatus int
		wantCode   httpapi.Code
		wantAllow  string
	}{
		{"unknown path", http.MethodGet, "/api/v1/does-not-exist", http.StatusNotFound, httpapi.CodeNotFound, ""},
		{"wrong method on status", http.MethodPost, "/api/v1/instance/status", http.StatusMethodNotAllowed, httpapi.CodeMethodNotAllowed, "GET"},
		{"wrong method on health", http.MethodPost, "/livez", http.StatusMethodNotAllowed, httpapi.CodeMethodNotAllowed, "GET"},
		{"wrong method on templated path", http.MethodPost, "/api/v1/organizations/abc", http.StatusMethodNotAllowed, httpapi.CodeMethodNotAllowed, "GET"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := newTestAPI()
			registerTemplatedProbe(t, api)
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			problem := decodeProblemDocument(t, rec, tc.wantCode)
			if len(problem.Errors) != 0 {
				t.Errorf("errors = %v, want empty", problem.Errors)
			}
			if tc.wantAllow != "" && rec.Header().Get("Allow") != tc.wantAllow {
				t.Errorf("Allow = %q, want %q", rec.Header().Get("Allow"), tc.wantAllow)
			}
		})
	}
}

func TestRequestErrorsFollowRFC9457WithoutEchoingValues(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)

	type testCase struct {
		name        string
		body        string
		contentType string
		wantCode    httpapi.Code
		check       func(t *testing.T, problem decodedProblem, rec *httptest.ResponseRecorder)
	}

	assertMessage := func(t *testing.T, problem decodedProblem, location, wantMessage string) {
		t.Helper()
		if got := messageAt(t, problem, location); got != wantMessage {
			t.Errorf("errors at %q = %q, want %q", location, got, wantMessage)
		}
	}

	tests := []testCase{
		{
			name:     "malformed JSON returns 400",
			body:     `{"name":"` + markers.Password,
			wantCode: httpapi.CodeBadRequest,
			check: func(t *testing.T, problem decodedProblem, _ *httptest.ResponseRecorder) {
				assertMessage(t, problem, "body", "malformed request")
			},
		},
		{
			name:     "validation failure returns 422",
			body:     `{"name":"` + markers.Password + `","count":99,"blob":"` + markers.Key + `"}`,
			wantCode: httpapi.CodeValidationFailed,
			check: func(t *testing.T, problem decodedProblem, _ *httptest.ResponseRecorder) {
				assertMessage(t, problem, "body.name", "expected length <= 16")
				assertMessage(t, problem, "body.count", "expected number <= 5")
			},
		},
		{
			name:     "unknown request field is rejected without naming it",
			body:     `{"name":"okay","count":1,"unknownField":"` + markers.Token + `"}`,
			wantCode: httpapi.CodeValidationFailed,
			check: func(t *testing.T, problem decodedProblem, rec *httptest.ResponseRecorder) {
				assertMessage(t, problem, "body", "unexpected property")
				if strings.Contains(rec.Body.String(), "unknownField") {
					t.Errorf("response echoes the unknown field name: %s", rec.Body.String())
				}
			},
		},
		{
			name:     "differently cased keys cannot bypass validation",
			body:     `{"name":"okay","count":1,"COUNT":99,"NAME":"x"}`,
			wantCode: httpapi.CodeValidationFailed,
			check: func(t *testing.T, problem decodedProblem, rec *httptest.ResponseRecorder) {
				if len(problem.Errors) < 2 {
					t.Fatalf("errors = %v, want both variant keys rejected", problem.Errors)
				}
				for _, field := range problem.Errors {
					if field["location"] != "body" || field["message"] != "unexpected property" {
						t.Errorf("error = %v, want unexpected property at body", field)
					}
				}
				if strings.Contains(rec.Body.String(), "COUNT") || strings.Contains(rec.Body.String(), "NAME") {
					t.Errorf("response echoes a submitted variant key: %s", rec.Body.String())
				}
			},
		},
		{
			name:     "wrong JSON type is rejected",
			body:     `{"name":["` + markers.Password + `"],"count":1}`,
			wantCode: httpapi.CodeValidationFailed,
			check: func(t *testing.T, problem decodedProblem, _ *httptest.ResponseRecorder) {
				assertMessage(t, problem, "body.name", "expected string")
			},
		},
		{
			name:     "format parser error does not echo the invalid email value",
			body:     `{"name":"okay","count":1,"email":"a@b.com ` + markers.Password + `"}`,
			wantCode: httpapi.CodeValidationFailed,
			check: func(t *testing.T, problem decodedProblem, _ *httptest.ResponseRecorder) {
				assertMessage(t, problem, "body.email", "invalid value")
			},
		},
		{
			name:     "small integer overflow does not echo the number",
			body:     `{"name":"okay","count":1,"small":98765}`,
			wantCode: httpapi.CodeValidationFailed,
			check: func(t *testing.T, problem decodedProblem, rec *httptest.ResponseRecorder) {
				if strings.Contains(rec.Body.String(), "98765") {
					t.Errorf("response echoes the submitted number: %s", rec.Body.String())
				}
				assertMessage(t, problem, "body", "invalid value")
			},
		},
		{
			name:     "schema bound message is not over-redacted",
			body:     `{"name":"okay","count":1,"score":1}`,
			wantCode: httpapi.CodeValidationFailed,
			check: func(t *testing.T, problem decodedProblem, _ *httptest.ResponseRecorder) {
				assertMessage(t, problem, "body.score", "expected number >= 100")
			},
		},
		{
			name:        "unsupported content type does not echo the value",
			body:        `{"name":"okay","count":1}`,
			contentType: markers.Token + "/x",
			wantCode:    httpapi.CodeUnsupportedMediaType,
			check: func(t *testing.T, problem decodedProblem, _ *httptest.ResponseRecorder) {
				assertMessage(t, problem, "body", "unsupported content type")
			},
		},
		{
			name:     "internal error is generic",
			body:     `{"name":"internal","count":1,"blob":"` + markers.Key + `"}`,
			wantCode: httpapi.CodeInternal,
			check: func(t *testing.T, problem decodedProblem, _ *httptest.ResponseRecorder) {
				if len(problem.Errors) != 0 {
					t.Errorf("errors = %v, want empty", problem.Errors)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			api := newProbeAPI(t, &logs)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/probe", strings.NewReader(tc.body))
			contentType := tc.contentType
			if contentType == "" {
				contentType = "application/json"
			}
			req.Header.Set("Content-Type", contentType)
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, req)

			problem := decodeProblemDocument(t, rec, tc.wantCode)
			tc.check(t, problem, rec)
			checker.Check(t, "response body", rec.Body.String())
			checker.Check(t, "logs", logs.String())
			for name, values := range rec.Header() {
				checker.Check(t, "response header "+name, strings.Join(values, "\n"))
			}
		})
	}
}

func messageAt(t *testing.T, problem decodedProblem, location string) string {
	t.Helper()
	for _, field := range problem.Errors {
		if field["location"] == location {
			return field["message"]
		}
	}
	t.Fatalf("no error at location %q; errors = %v", location, problem.Errors)
	return ""
}

func TestUnknownQueryParameterIsRejectedWithoutEcho(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	var logs bytes.Buffer
	api := newProbeAPI(t, &logs)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/instance/status?key="+url.QueryEscape(markers.Key), nil)
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)

	problem := decodeProblemDocument(t, rec, httpapi.CodeValidationFailed)
	if len(problem.Errors) == 0 || problem.Errors[0]["location"] != "query" || problem.Errors[0]["message"] != "unknown query parameter" {
		t.Errorf("errors = %v, want unknown query parameter at query", problem.Errors)
	}
	if strings.Contains(rec.Body.String(), "key") {
		t.Errorf("response echoes the unknown query parameter name: %s", rec.Body.String())
	}
	checker.Check(t, "response body", rec.Body.String())
	checker.Check(t, "logs", logs.String())
	if strings.Contains(logs.String(), "?") {
		t.Errorf("logs contain the query string: %s", logs.String())
	}
}

func TestNonCanonicalPathUsesProblemFallbackWithoutEcho(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	var logs bytes.Buffer
	api := newProbeAPI(t, &logs)

	req := httptest.NewRequest(http.MethodGet, "/api/v1//instance/status?token="+url.QueryEscape(markers.Token), nil)
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 problem instead of a redirect (%s)", rec.Code, rec.Body.String())
	}
	if location := rec.Header().Get("Location"); location != "" {
		t.Errorf("Location = %q, want no redirect", location)
	}
	decodeProblemDocument(t, rec, httpapi.CodeNotFound)
	checker.Check(t, "response body", rec.Body.String())
	checker.Check(t, "logs", logs.String())
	for name, values := range rec.Header() {
		checker.Check(t, "response header "+name, strings.Join(values, "\n"))
	}
}

func TestRequestLogsUseMatchedRoutePatternInsteadOfRawPath(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	var logs bytes.Buffer
	api := newProbeAPI(t, &logs)
	registerTemplatedProbe(t, api)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/probe/"+markers.Key, nil)
	req.Header.Set("Cookie", "__Host-scytale_session=test-session")
	api.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("templated route status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	output := logs.String()
	if !strings.Contains(output, `"route":"/api/v1/probe/{probe_id}"`) {
		t.Errorf("logs = %s, want matched route pattern", output)
	}
	checker.Check(t, "logs", output)

	logs.Reset()
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/unknown/"+markers.Token, nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown path status = %d, want 404", rec.Code)
	}
	output = logs.String()
	if !strings.Contains(output, `"route":"unmatched"`) {
		t.Errorf("logs = %s, want unmatched route label", output)
	}
	checker.Check(t, "logs", output)
}

func TestRequestBodyLimitIsOneMiB(t *testing.T) {
	var logs bytes.Buffer
	api := newProbeAPI(t, &logs)
	bodyOfSize := func(total int) string {
		const prefix = `{"name":"okay","count":1,"blob":"`
		const suffix = `"}`
		if total < len(prefix)+len(suffix) {
			t.Fatalf("total %d is too small for the probe body", total)
		}
		return prefix + strings.Repeat("a", total-len(prefix)-len(suffix)) + suffix
	}

	exactly := bodyOfSize(1 << 20)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/probe", strings.NewReader(exactly))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("1 MiB body status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}

	over := bodyOfSize(1<<20 + 1)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/probe", strings.NewReader(over))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	problem := decodeProblemDocument(t, rec, httpapi.CodePayloadTooLarge)
	if !strings.Contains(problem.Detail, "1 MiB") {
		t.Errorf("detail = %q, want the 1 MiB limit", problem.Detail)
	}
	if strings.Contains(rec.Body.String(), "1048577") {
		t.Errorf("response exposes the internal body limit arithmetic: %s", rec.Body.String())
	}

	t.Run("declared oversized body on an operation without a body", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/instance/status", strings.NewReader(strings.Repeat("a", 2<<20)))
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		decodeProblemDocument(t, rec, httpapi.CodePayloadTooLarge)
	})

	t.Run("chunked oversized body on a body operation", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/probe", strings.NewReader(bodyOfSize(1<<20+1)))
		req.Header.Set("Content-Type", "application/json")
		req.ContentLength = -1
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		decodeProblemDocument(t, rec, httpapi.CodePayloadTooLarge)
	})
}

func expectedSecurity(mode httpapi.AuthMode) []map[string][]string {
	switch mode {
	case httpapi.AuthPublic:
		return nil
	case httpapi.AuthUser:
		return []map[string][]string{{"sessionCookie": {}}}
	case httpapi.AuthPrincipal:
		return []map[string][]string{{"sessionCookie": {}}, {"bearerToken": {}}}
	default:
		return nil
	}
}

func TestEveryOperationDeclaresAuthenticationMode(t *testing.T) {
	api := newTestAPI()
	if err := api.ValidateAuthModes(); err != nil {
		t.Fatalf("ValidateAuthModes() error = %v", err)
	}
	operations := api.Operations()
	if len(operations) == 0 {
		t.Fatal("no operations registered")
	}
	spec := api.OpenAPI()
	for _, info := range operations {
		item := spec.Paths[info.Path]
		if item == nil {
			t.Errorf("%s %s is missing from OpenAPI paths", info.Method, info.Path)
			continue
		}
		op := operationAt(t, item, info.Method)
		mode, ok := op.Extensions["x-scytale-auth"].(string)
		if !ok {
			t.Errorf("%s %s has no x-scytale-auth extension", info.Method, info.Path)
			continue
		}
		if mode != string(info.Auth) {
			t.Errorf("%s %s documents mode %q, want %q", info.Method, info.Path, mode, info.Auth)
		}
		if want := expectedSecurity(info.Auth); !reflect.DeepEqual(op.Security, want) {
			t.Errorf("%s %s security = %v, want %v for mode %q", info.Method, info.Path, op.Security, want, info.Auth)
		}
	}
}

func TestProtectedOperationsDocumentTheirSecurityRequirements(t *testing.T) {
	api := newTestAPI()
	noContent := func(context.Context, *struct{}) (*probeOutput, error) {
		return &probeOutput{}, nil
	}
	httpapi.Register[struct{}, probeOutput](api, httpapi.AuthUser, huma.Operation{
		OperationID: "userProbe", Method: http.MethodGet, Path: "/api/v1/user-probe",
	}, noContent)
	httpapi.Register[struct{}, probeOutput](api, httpapi.AuthPrincipal, huma.Operation{
		OperationID: "principalProbe", Method: http.MethodGet, Path: "/api/v1/principal-probe",
	}, noContent)
	if err := api.ValidateAuthModes(); err != nil {
		t.Fatalf("ValidateAuthModes() error = %v", err)
	}

	userOp := operationAt(t, api.OpenAPI().Paths["/api/v1/user-probe"], http.MethodGet)
	if got := userOp.Extensions["x-scytale-auth"]; got != string(httpapi.AuthUser) {
		t.Errorf("user probe x-scytale-auth = %v, want user", got)
	}
	if !reflect.DeepEqual(userOp.Security, expectedSecurity(httpapi.AuthUser)) {
		t.Errorf("user probe security = %v, want %v", userOp.Security, expectedSecurity(httpapi.AuthUser))
	}

	principalOp := operationAt(t, api.OpenAPI().Paths["/api/v1/principal-probe"], http.MethodGet)
	if got := principalOp.Extensions["x-scytale-auth"]; got != string(httpapi.AuthPrincipal) {
		t.Errorf("principal probe x-scytale-auth = %v, want principal", got)
	}
	if !reflect.DeepEqual(principalOp.Security, expectedSecurity(httpapi.AuthPrincipal)) {
		t.Errorf("principal probe security = %v, want %v", principalOp.Security, expectedSecurity(httpapi.AuthPrincipal))
	}
}

func TestRegisterRejectsMissingOrInvalidAuthMode(t *testing.T) {
	api := newTestAPI()
	handler := func(context.Context, *struct{}) (*probeOutput, error) { return &probeOutput{}, nil }
	for _, mode := range []httpapi.AuthMode{"", "everyone"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Register with auth mode %q did not panic", mode)
				}
			}()
			httpapi.Register[struct{}, probeOutput](api, mode, huma.Operation{
				OperationID: "invalidProbe", Method: http.MethodGet, Path: "/api/v1/invalid-probe",
			}, handler)
		}()
	}
}

// leakRequest builds a request whose query, headers and body all carry the
// planted markers.
func leakRequest(method, target string, markers testleak.Markers) *http.Request {
	body := `{"name":"` + markers.Password + `","count":99,"blob":"` + markers.Key + `","unexpected":"` + markers.Token + `"}`
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+markers.Token)
	req.Header.Set("Cookie", "session="+markers.Password)
	req.Header.Set("X-Key-Marker", markers.Key)
	return req
}

func TestNoOperationLeaksPlantedMarkers(t *testing.T) {
	var logs bytes.Buffer
	api := newProbeAPI(t, &logs)

	builders := map[string]func(testleak.Markers) *http.Request{
		"GET /livez": func(markers testleak.Markers) *http.Request {
			return leakRequest(http.MethodGet, "/livez?probe="+url.QueryEscape(markers.Token), markers)
		},
		"GET /readyz": func(markers testleak.Markers) *http.Request {
			return leakRequest(http.MethodGet, "/readyz?probe="+url.QueryEscape(markers.Token), markers)
		},
		"GET /api/v1/instance/status": func(markers testleak.Markers) *http.Request {
			return leakRequest(http.MethodGet, "/api/v1/instance/status?key="+url.QueryEscape(markers.Key), markers)
		},
		"POST /api/v1/probe": func(markers testleak.Markers) *http.Request {
			return leakRequest(http.MethodPost, "/api/v1/probe?token="+url.QueryEscape(markers.Token), markers)
		},
		"POST /api/v1/auth/login": func(markers testleak.Markers) *http.Request {
			body := `{"email":"` + markers.Key + `@example.com","password":"` + markers.Password + `"}`
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login?token="+url.QueryEscape(markers.Token), strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+markers.Token)
			req.Header.Set("Cookie", "__Host-scytale_session="+markers.Password)
			return req
		},
		"POST /api/v1/instance/setup": func(markers testleak.Markers) *http.Request {
			body := `{"name":"` + markers.Key + `","email":"` + markers.Key + `@example.com","password":"` + markers.Password +
				`","organization_name":"` + markers.Key + `","bootstrap_token":"` + markers.Token + `"}`
			req := httptest.NewRequest(http.MethodPost, "/api/v1/instance/setup?token="+url.QueryEscape(markers.Token), strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+markers.Token)
			req.Header.Set("Cookie", "__Host-scytale_session="+markers.Password)
			return req
		},
		"POST /api/v1/auth/logout": func(markers testleak.Markers) *http.Request {
			req := leakRequest(http.MethodPost, "/api/v1/auth/logout?token="+url.QueryEscape(markers.Token), markers)
			req.Header.Set("Cookie", "__Host-scytale_session="+markers.Password)
			return req
		},
		"GET /api/v1/users/me": func(markers testleak.Markers) *http.Request {
			req := leakRequest(http.MethodGet, "/api/v1/users/me?token="+url.QueryEscape(markers.Token), markers)
			req.Header.Set("Cookie", "__Host-scytale_session="+markers.Password)
			return req
		},
		"GET /api/v1/organizations": func(markers testleak.Markers) *http.Request {
			req := leakRequest(http.MethodGet, "/api/v1/organizations?token="+url.QueryEscape(markers.Token), markers)
			req.Header.Set("Cookie", "__Host-scytale_session="+markers.Password)
			return req
		},
		"GET /api/v1/organizations/{organization_id}": func(markers testleak.Markers) *http.Request {
			req := leakRequest(http.MethodGet, "/api/v1/organizations/"+markers.Key+"?token="+url.QueryEscape(markers.Token), markers)
			req.Header.Set("Cookie", "__Host-scytale_session="+markers.Password)
			return req
		},
	}

	operations := api.Operations()
	covered := 0
	for _, info := range operations {
		key := info.Method + " " + info.Path
		build, ok := builders[key]
		if !ok {
			t.Errorf("operation %s has no leak test data", key)
			continue
		}
		covered++
		t.Run(key, func(t *testing.T) {
			markers := testleak.NewMarkers(t)
			checker := testleak.NewChecker(markers)
			before := logs.Len()
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, build(markers))
			requestLogs := logs.String()[before:]

			checker.Check(t, "response body", rec.Body.String())
			checker.Check(t, "request logs", requestLogs)
			for name, values := range rec.Header() {
				checker.Check(t, "response header "+name, strings.Join(values, "\n"))
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
		})
	}
	if covered != len(builders) {
		t.Errorf("covered %d operations but test data has %d entries", covered, len(builders))
	}
}

type decodedProblem struct {
	Type      string
	Title     string
	Status    int
	Detail    string
	Code      string
	RequestID string
	Errors    []map[string]string
}

func decodeProblemDocument(t *testing.T, rec *httptest.ResponseRecorder, wantCode httpapi.Code) decodedProblem {
	t.Helper()
	if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	requestID := rec.Header().Get("X-Request-Id")
	if requestID == "" {
		t.Error("missing X-Request-Id header")
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("error body is not JSON: %v (%s)", err, rec.Body.String())
	}
	allowed := map[string]bool{
		"type": true, "title": true, "status": true, "detail": true,
		"code": true, "request_id": true, "errors": true,
	}
	for key := range raw {
		if !allowed[key] {
			t.Errorf("problem document has unexpected field %q", key)
		}
	}
	for key := range allowed {
		if _, ok := raw[key]; !ok {
			t.Errorf("problem document is missing %q", key)
		}
	}

	var fields struct {
		Type      string `json:"type"`
		Title     string `json:"title"`
		Status    int    `json:"status"`
		Detail    string `json:"detail"`
		Code      string `json:"code"`
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &fields); err != nil {
		t.Fatalf("decode problem: %v", err)
	}
	doc := decodedProblem{
		Type: fields.Type, Title: fields.Title, Status: fields.Status,
		Detail: fields.Detail, Code: fields.Code, RequestID: fields.RequestID,
	}
	if doc.Status != rec.Code {
		t.Errorf("problem status = %d, want HTTP status %d", doc.Status, rec.Code)
	}
	if doc.Code != string(wantCode) {
		t.Errorf("code = %q, want %q", doc.Code, wantCode)
	}
	if doc.Type != "about:blank" {
		t.Errorf("type = %q, want about:blank", doc.Type)
	}
	if doc.Title == "" || doc.Detail == "" {
		t.Errorf("title/detail must not be empty: %q/%q", doc.Title, doc.Detail)
	}
	if doc.RequestID != requestID {
		t.Errorf("request_id = %q, want header %q", doc.RequestID, requestID)
	}

	var rawErrors []json.RawMessage
	if err := json.Unmarshal(raw["errors"], &rawErrors); err != nil {
		t.Fatalf("errors is not an array: %v (%s)", err, raw["errors"])
	}
	if rawErrors == nil {
		t.Error("errors must be a JSON array, not null")
	}
	for i, rawError := range rawErrors {
		var fields map[string]string
		if err := json.Unmarshal(rawError, &fields); err != nil {
			t.Fatalf("errors[%d] is not an object of strings: %v", i, err)
		}
		if len(fields) != 2 {
			t.Errorf("errors[%d] = %v, want only location and message", i, fields)
		}
		if fields["location"] == "" || fields["message"] == "" {
			t.Errorf("errors[%d] = %v, want non-empty location and message", i, fields)
		}
		doc.Errors = append(doc.Errors, fields)
	}
	return doc
}

func TestParameterizedAndLiteralRoutesResolveLikeServeMux(t *testing.T) {
	const (
		literalPath = "/api/v1/probe/current"
		paramPath   = "/api/v1/probe/{probe_id}"
	)
	okHandler := func(context.Context, *struct{}) (*probeOutput, error) {
		return &probeOutput{Body: probeResult{OK: true}}, nil
	}
	registerParam := func(api *httpapi.API, mode httpapi.AuthMode, id string) {
		httpapi.Register[struct{}, probeOutput](api, mode, huma.Operation{
			OperationID: id, Method: http.MethodGet, Path: paramPath,
		}, okHandler)
	}
	registerLiteral := func(api *httpapi.API, mode httpapi.AuthMode, id string) {
		httpapi.Register[struct{}, probeOutput](api, mode, huma.Operation{
			OperationID: id, Method: http.MethodGet, Path: literalPath,
		}, okHandler)
	}

	for _, order := range []string{"literal registered first", "parameterized registered first"} {
		t.Run(order, func(t *testing.T) {
			var logs bytes.Buffer
			api := newTestAPI(func(opts *httpapi.Options) {
				opts.Logger = logging.New(&logs, slog.LevelInfo)
			})
			if order == "literal registered first" {
				registerLiteral(api, httpapi.AuthPublic, "literalProbe")
				registerParam(api, httpapi.AuthUser, "paramProbe")
			} else {
				registerParam(api, httpapi.AuthUser, "paramProbe")
				registerLiteral(api, httpapi.AuthPublic, "literalProbe")
			}

			serve := func(method, path string) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				api.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
				return rec
			}

			// The literal route is public, so an unauthenticated GET or HEAD must
			// reach it rather than the protected parameterized route.
			rec := serve(http.MethodGet, literalPath)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET literal status = %d, want 200 (literal route lost to parameterized route)", rec.Code)
			}
			if !strings.Contains(logs.String(), `"route":"`+literalPath+`"`) {
				t.Errorf("logs = %s, want route label %q", logs.String(), literalPath)
			}

			logs.Reset()
			rec = serve(http.MethodHead, literalPath)
			if rec.Code != http.StatusOK {
				t.Fatalf("HEAD literal status = %d, want 200", rec.Code)
			}

			logs.Reset()
			rec = serve(http.MethodGet, "/api/v1/probe/other")
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("GET parameterized status = %d, want 401 (parameterized route lost to literal route)", rec.Code)
			}
			if !strings.Contains(logs.String(), `"route":"`+paramPath+`"`) {
				t.Errorf("logs = %s, want route label %q", logs.String(), paramPath)
			}

			rec = serve(http.MethodHead, "/api/v1/probe/other")
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("HEAD parameterized status = %d, want 401", rec.Code)
			}
		})
	}

	t.Run("method-specific literal does not shadow a parameterized route for another method", func(t *testing.T) {
		var logs bytes.Buffer
		api := newTestAPI(func(opts *httpapi.Options) {
			opts.Logger = logging.New(&logs, slog.LevelInfo)
		})
		httpapi.Register[struct{}, probeOutput](api, httpapi.AuthPublic, huma.Operation{
			OperationID: "literalPostProbe", Method: http.MethodPost, Path: literalPath,
		}, func(context.Context, *struct{}) (*probeOutput, error) {
			return &probeOutput{Body: probeResult{OK: true}}, nil
		})
		registerParam(api, httpapi.AuthUser, "paramProbe")

		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, literalPath, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET literal path status = %d, want 401 from the GET parameterized route", rec.Code)
		}
		if !strings.Contains(logs.String(), `"route":"`+paramPath+`"`) {
			t.Errorf("logs = %s, want the GET route pattern %q", logs.String(), paramPath)
		}
	})
}

func TestNonCanonicalPathsAreNeverAuthenticatedOrMethodMatched(t *testing.T) {
	var logs bytes.Buffer
	api := newTestAPI(func(opts *httpapi.Options) {
		opts.Logger = logging.New(&logs, slog.LevelInfo)
	})
	registerTemplatedProbe(t, api)

	for _, path := range []string{
		"/api/v1/organizations/..",
		"/api/v1/organizations/.",
		"/api/v1/probe/..",
		"/api/v1/probe/.",
	} {
		for _, tc := range []struct {
			name          string
			method        string
			authenticated bool
		}{
			{"anonymous GET", http.MethodGet, false},
			{"authenticated GET", http.MethodGet, true},
			{"anonymous POST", http.MethodPost, false},
			{"authenticated POST", http.MethodPost, true},
		} {
			t.Run(path+" "+tc.name, func(t *testing.T) {
				logs.Reset()
				req := httptest.NewRequest(tc.method, path, nil)
				if tc.authenticated {
					req.Header.Set("Cookie", "__Host-scytale_session=test-session")
				}
				rec := httptest.NewRecorder()
				api.ServeHTTP(rec, req)

				if rec.Code != http.StatusNotFound {
					t.Fatalf("status = %d, want 404 problem fallback (%s)", rec.Code, rec.Body.String())
				}
				if allow := rec.Header().Get("Allow"); allow != "" {
					t.Errorf("Allow = %q, want no Allow header on a non-canonical path", allow)
				}
				if location := rec.Header().Get("Location"); location != "" {
					t.Errorf("Location = %q, want no redirect", location)
				}
				decodeProblemDocument(t, rec, httpapi.CodeNotFound)
				output := logs.String()
				if strings.Contains(output, `"route":"/api/v1/probe/{probe_id}"`) || strings.Contains(output, `"route":"/api/v1/organizations/{organization_id}"`) {
					t.Errorf("logs = %s, want no parameterized route label for a non-canonical path", output)
				}
				if !strings.Contains(output, `"route":"unmatched"`) {
					t.Errorf("logs = %s, want route label unmatched", output)
				}
			})
		}
	}
}

func TestAllowHeaderListsEachMethodOnceAcrossOverlappingRoutes(t *testing.T) {
	var logs bytes.Buffer
	api := newTestAPI(func(opts *httpapi.Options) {
		opts.Logger = logging.New(&logs, slog.LevelInfo)
	})
	httpapi.Register[struct{}, probeOutput](api, httpapi.AuthPublic, huma.Operation{
		OperationID: "literalAllowProbe",
		Method:      http.MethodGet,
		Path:        "/api/v1/probe/current",
	}, func(context.Context, *struct{}) (*probeOutput, error) {
		return &probeOutput{Body: probeResult{OK: true}}, nil
	})
	registerTemplatedProbe(t, api)

	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/probe/current", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405 (%s)", rec.Code, rec.Body.String())
	}
	if allow := rec.Header().Get("Allow"); allow != "GET" {
		t.Errorf("Allow = %q, want a single GET for overlapping literal and parameterized routes", allow)
	}
	decodeProblemDocument(t, rec, httpapi.CodeMethodNotAllowed)
}

func operationAt(t *testing.T, item *huma.PathItem, method string) *huma.Operation {
	t.Helper()
	switch method {
	case http.MethodGet:
		return item.Get
	case http.MethodPost:
		return item.Post
	default:
		t.Fatalf("unsupported test method %s", method)
		return nil
	}
}
