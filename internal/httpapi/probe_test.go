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
	api := httpapi.New(httpapi.Options{
		Logger:                 logger,
		Instance:               staticInstanceState{},
		BootstrapTokenRequired: true,
	})
	registerProbe(t, api)
	return api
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
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api := httpapi.New(httpapi.Options{Logger: discardLogger(), Instance: staticInstanceState{}})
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

	tests := []struct {
		name     string
		body     string
		wantCode httpapi.Code
		location string
	}{
		{
			name:     "malformed JSON returns 400",
			body:     `{"name":"` + markers.Password,
			wantCode: httpapi.CodeBadRequest,
			location: "body",
		},
		{
			name:     "validation failure returns 422",
			body:     `{"name":"` + markers.Password + `","count":99,"blob":"` + markers.Key + `"}`,
			wantCode: httpapi.CodeValidationFailed,
			location: "body.name",
		},
		{
			name:     "unknown request field is rejected",
			body:     `{"name":"okay","count":1,"unexpected":"` + markers.Token + `"}`,
			wantCode: httpapi.CodeValidationFailed,
			location: "body.unexpected",
		},
		{
			name:     "wrong JSON type is rejected",
			body:     `{"name":["` + markers.Password + `"],"count":1}`,
			wantCode: httpapi.CodeValidationFailed,
			location: "body.name",
		},
		{
			name:     "format error does not echo the invalid value",
			body:     `{"name":"okay","count":1,"email":"` + markers.Password + `"}`,
			wantCode: httpapi.CodeValidationFailed,
			location: "body.email",
		},
		{
			name:     "internal error is generic",
			body:     `{"name":"internal","count":1,"blob":"` + markers.Key + `"}`,
			wantCode: httpapi.CodeInternal,
			location: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			api := newProbeAPI(t, &logs)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/probe", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, req)

			problem := decodeProblemDocument(t, rec, tc.wantCode)
			if tc.location != "" {
				if len(problem.Errors) == 0 {
					t.Fatal("errors[] is empty, want at least one field error")
				}
				found := false
				for _, field := range problem.Errors {
					if field["location"] == tc.location {
						found = true
					}
				}
				if !found {
					t.Errorf("errors locations = %v, want %q", problem.Errors, tc.location)
				}
			}
			checker.Check(t, "response body", rec.Body.String())
			checker.Check(t, "logs", logs.String())
			for name, values := range rec.Header() {
				checker.Check(t, "response header "+name, strings.Join(values, "\n"))
			}
		})
	}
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
	if len(problem.Errors) == 0 || problem.Errors[0]["location"] != "query.key" {
		t.Errorf("errors = %v, want location query.key", problem.Errors)
	}
	checker.Check(t, "response body", rec.Body.String())
	checker.Check(t, "logs", logs.String())
	if strings.Contains(logs.String(), "?") {
		t.Errorf("logs contain the query string: %s", logs.String())
	}
}

func TestRequestBodyLimitIsOneMiB(t *testing.T) {
	api := newProbeAPI(t, nil)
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
}

func TestEveryOperationDeclaresAuthenticationMode(t *testing.T) {
	api := httpapi.New(httpapi.Options{Logger: discardLogger(), Instance: staticInstanceState{}})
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
		if info.Auth != httpapi.AuthPublic {
			t.Errorf("%s %s is %q; this ticket registers only public operations", info.Method, info.Path, info.Auth)
		}
		if len(op.Security) != 0 {
			t.Errorf("%s %s is public but documents security %v", info.Method, info.Path, op.Security)
		}
	}
}

func TestProtectedOperationsDocumentTheirSecurityRequirements(t *testing.T) {
	api := httpapi.New(httpapi.Options{Logger: discardLogger(), Instance: staticInstanceState{}})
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
	if len(userOp.Security) != 1 || len(userOp.Security[0]) != 1 {
		t.Fatalf("user probe security = %v, want session cookie only", userOp.Security)
	}
	if _, ok := userOp.Security[0]["sessionCookie"]; !ok {
		t.Errorf("user probe security = %v, want sessionCookie requirement", userOp.Security)
	}

	principalOp := operationAt(t, api.OpenAPI().Paths["/api/v1/principal-probe"], http.MethodGet)
	if got := principalOp.Extensions["x-scytale-auth"]; got != string(httpapi.AuthPrincipal) {
		t.Errorf("principal probe x-scytale-auth = %v, want principal", got)
	}
	if len(principalOp.Security) != 2 {
		t.Fatalf("principal probe security = %v, want session cookie or bearer requirement", principalOp.Security)
	}
	if _, ok := principalOp.Security[0]["sessionCookie"]; !ok {
		t.Errorf("principal probe security = %v, want sessionCookie requirement", principalOp.Security)
	}
	if _, ok := principalOp.Security[1]["bearerToken"]; !ok {
		t.Errorf("principal probe security = %v, want bearerToken requirement", principalOp.Security)
	}
}

func TestRegisterRejectsMissingOrInvalidAuthMode(t *testing.T) {
	api := httpapi.New(httpapi.Options{Logger: discardLogger(), Instance: staticInstanceState{}})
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

func TestPlantedMarkersNeverReachErrorsLogsOrURLs(t *testing.T) {
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)
	var logs bytes.Buffer
	api := newProbeAPI(t, &logs)

	requests := []struct {
		name   string
		method string
		target string
		body   string
	}{
		{
			name:   "validation errors with markers everywhere",
			method: http.MethodPost,
			target: "/api/v1/probe?token=" + url.QueryEscape(markers.Token),
			body: `{"name":"` + markers.Password + `","count":99,"blob":"` + markers.Key +
				`","unexpected":"` + markers.Token + `"}`,
		},
		{
			name:   "malformed body with markers",
			method: http.MethodPost,
			target: "/api/v1/probe",
			body:   `{"name":"` + markers.Password + `","blob":"` + markers.Key + `","token":"` + markers.Token,
		},
		{
			name:   "unknown query parameter with key marker",
			method: http.MethodGet,
			target: "/api/v1/instance/status?key=" + url.QueryEscape(markers.Key),
		},
	}
	for _, tc := range requests {
		t.Run(tc.name, func(t *testing.T) {
			before := logs.Len()
			req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
			if tc.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			req.Header.Set("Authorization", "Bearer "+markers.Token)
			req.Header.Set("Cookie", "session="+markers.Password)
			rec := httptest.NewRecorder()
			api.ServeHTTP(rec, req)

			if rec.Code < 400 {
				t.Fatalf("status = %d, want an error response (%s)", rec.Code, rec.Body.String())
			}
			requestLogs := logs.String()[before:]
			checker.Check(t, "error body", rec.Body.String())
			checker.Check(t, "request logs", requestLogs)
			for name, values := range rec.Header() {
				checker.Check(t, "response header "+name, strings.Join(values, "\n"))
			}
		})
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
