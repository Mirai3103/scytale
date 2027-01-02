package httpapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/httpapi"
	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/logging"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/Mirai3103/scytale/internal/testleak"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	testSessionIdleTTL = 7 * 24 * time.Hour
	testSessionMaxTTL  = 30 * 24 * time.Hour
)

type authClock struct {
	now time.Time
}

func (c *authClock) Now() time.Time {
	return c.now
}

type authFixture struct {
	api            *httpapi.API
	pool           *pgxpool.Pool
	clock          *authClock
	markers        testleak.Markers
	password       string
	userID         string
	organizationID string
	tenancy        *tenancy.Service
	cookieName     string
	logs           *bytes.Buffer
}

func newAuthFixture(t *testing.T) *authFixture {
	t.Helper()
	return newAuthFixtureWith(t, false, "https://scytale.example.com", nil)
}

func newAuthFixtureWith(t *testing.T, cookieInsecure bool, publicURLRaw string, trustedOrigins []string) *authFixture {
	t.Helper()
	ctx := context.Background()
	pool, err := postgres.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)
	clock := &authClock{now: time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)}
	auditService := audit.New(pool, audit.Options{Now: clock.Now})
	if err := auditService.EnsurePartitions(ctx); err != nil {
		t.Fatalf("EnsurePartitions() error = %v", err)
	}
	tenancyService := tenancy.New(pool, tenancy.Options{Audit: auditService})
	service := identity.New(pool, identity.Options{
		Audit:             auditService,
		Tenancy:           tenancyService,
		Now:               clock.Now,
		WebSessionIdleTTL: testSessionIdleTTL,
		WebSessionMaxTTL:  testSessionMaxTTL,
	})
	markers := testleak.NewMarkers(t)
	bootstrapped, err := service.Bootstrap(ctx, identity.BootstrapInput{
		Name:             "Ada Lovelace",
		Email:            "  Ada@Example.COM  ",
		Password:         redact.New(markers.Password),
		OrganizationName: "Acme Corp",
		Actor:            audit.Actor{Kind: audit.ActorServerOperator},
	})
	if err != nil {
		t.Fatalf("Bootstrap() error = %v", err)
	}
	publicURL, err := url.Parse(publicURLRaw)
	if err != nil {
		t.Fatalf("parse public URL: %v", err)
	}
	var logs bytes.Buffer
	logger := logging.New(&logs, slog.LevelInfo)
	api := httpapi.New(httpapi.Options{
		Logger:                 logger,
		Instance:               service,
		Sessions:               service,
		Organizations:          tenancyService,
		CookieInsecure:         cookieInsecure,
		PublicURL:              publicURL,
		TrustedOrigins:         trustedOrigins,
		BootstrapTokenRequired: true,
	})
	cookieName := "__Host-scytale_session"
	if cookieInsecure {
		cookieName = "scytale_session"
	}
	return &authFixture{
		api:            api,
		pool:           pool,
		clock:          clock,
		markers:        markers,
		password:       markers.Password,
		userID:         bootstrapped.UserID,
		organizationID: bootstrapped.OrganizationID,
		tenancy:        tenancyService,
		cookieName:     cookieName,
		logs:           &logs,
	}
}

func loginJSON(t *testing.T, email, password string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{"email": email, "password": password})
	if err != nil {
		t.Fatalf("encode login body: %v", err)
	}
	return string(body)
}

func (f *authFixture) request(method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	if body != "" {
		if headers == nil {
			headers = map[string]string{}
		}
		if _, ok := headers["Content-Type"]; !ok {
			headers["Content-Type"] = "application/json"
		}
	}
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	rec := httptest.NewRecorder()
	f.api.ServeHTTP(rec, req)
	return rec
}

func (f *authFixture) cookieValue(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	cookies := rec.Result().Cookies()
	for _, cookie := range cookies {
		if cookie.Name == f.cookieName {
			return cookie.Value
		}
	}
	t.Fatalf("response has no %s cookie; Set-Cookie = %q", f.cookieName, rec.Header().Get("Set-Cookie"))
	return ""
}

func (f *authFixture) loginCookie(t *testing.T) string {
	t.Helper()
	rec := f.request(http.MethodPost, "/api/v1/auth/login", loginJSON(t, "ada@example.com", f.password), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	return f.cookieName + "=" + f.cookieValue(t, rec)
}

func (f *authFixture) scanLeaks(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	checker := testleak.NewChecker(f.markers)
	checker.Check(t, "response body", rec.Body.String())
	for name, values := range rec.Header() {
		checker.Check(t, "response header "+name, strings.Join(values, "\n"))
	}
	checker.Check(t, "request logs", f.logs.String())
	testaudit.CheckLeaks(t, checker, testaudit.Rows(t, f.pool))
}

func decodeCookieToken(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		t.Fatalf("cookie value is not unpadded base64url: %v", err)
	}
	return raw
}

func TestLoginSetsAnHttpOnlySameSiteLaxCookieAndNeverReturnsTheTokenInJSON(t *testing.T) {
	f := newAuthFixture(t)
	rec := f.request(http.MethodPost, "/api/v1/auth/login",
		loginJSON(t, "  ADA@example.com  ", f.password), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	cookieHeader := rec.Header().Get("Set-Cookie")
	cookie := rec.Result().Cookies()[0]
	if cookie.Name != "__Host-scytale_session" {
		t.Errorf("cookie name = %q, want __Host-scytale_session", cookie.Name)
	}
	if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" {
		t.Errorf("cookie = %+v, want HttpOnly, Secure, SameSite=Lax, Path=/", cookie)
	}
	if cookie.MaxAge != int(testSessionMaxTTL/time.Second) {
		t.Errorf("cookie MaxAge = %d, want %d", cookie.MaxAge, int(testSessionMaxTTL/time.Second))
	}
	wantExpiry := f.clock.Now().Add(testSessionMaxTTL)
	if !cookie.Expires.Equal(wantExpiry) {
		t.Errorf("cookie Expires = %v, want %v", cookie.Expires, wantExpiry)
	}
	rawToken := decodeCookieToken(t, cookie.Value)
	if len(rawToken) != 32 {
		t.Fatalf("decoded cookie value length = %d, want 32 random bytes", len(rawToken))
	}

	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("login body is not JSON: %v (%s)", err, rec.Body.String())
	}
	if body["id"] != f.userID || body["email"] != "ada@example.com" || body["name"] != "Ada Lovelace" || body["is_instance_admin"] != true {
		t.Errorf("login body = %v, want the signed-in User", body)
	}
	if strings.Contains(rec.Body.String(), cookie.Value) {
		t.Error("login JSON body contains the session token")
	}
	if strings.Contains(cookieHeader, "HttpOnly") == false || strings.Contains(cookieHeader, "SameSite=Lax") == false {
		t.Errorf("raw Set-Cookie = %q, want HttpOnly and SameSite=Lax", cookieHeader)
	}

	var tokenHash []byte
	if err := f.pool.QueryRow(context.Background(), `SELECT token_hash FROM user_sessions`).Scan(&tokenHash); err != nil {
		t.Fatalf("read session token hash: %v", err)
	}
	wantHash := sha256.Sum256(rawToken)
	if string(tokenHash) != string(wantHash[:]) {
		t.Error("stored token_hash is not the SHA-256 of the 32 random token bytes")
	}

	logins := 0
	for _, row := range testaudit.Rows(t, f.pool) {
		if row.EventType == "user.login" && row.Outcome == "success" {
			logins++
		}
	}
	if logins != 1 {
		t.Errorf("user.login success rows = %d, want 1", logins)
	}
	f.scanLeaks(t, rec)
}

func TestLoginUsesThePlainCookieNameWhenCookieInsecureIsTrue(t *testing.T) {
	f := newAuthFixtureWith(t, true, "https://scytale.example.com", nil)
	rec := f.request(http.MethodPost, "/api/v1/auth/login",
		loginJSON(t, "ada@example.com", f.password), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	cookie := rec.Result().Cookies()[0]
	if cookie.Name != "scytale_session" || cookie.Secure {
		t.Errorf("cookie = %+v, want the plain scytale_session name without Secure", cookie)
	}
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" {
		t.Errorf("cookie = %+v, want HttpOnly, SameSite=Lax, Path=/", cookie)
	}
}

func TestLoginCredentialFailuresReturnTheSameError(t *testing.T) {
	f := newAuthFixture(t)
	wrong := f.request(http.MethodPost, "/api/v1/auth/login",
		loginJSON(t, "ada@example.com", f.markers.Password+"x"), nil)
	unknownEmail := "nobody-" + f.markers.Token + "@example.com"
	unknown := f.request(http.MethodPost, "/api/v1/auth/login",
		loginJSON(t, unknownEmail, f.markers.Password), nil)

	for name, rec := range map[string]*httptest.ResponseRecorder{"wrong password": wrong, "unknown email": unknown} {
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s status = %d, want 401 (%s)", name, rec.Code, rec.Body.String())
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Errorf("%s set a cookie", name)
		}
		problem := decodeProblemDocument(t, rec, httpapi.CodeInvalidCredentials)
		if problem.Detail != "Invalid email or password." {
			t.Errorf("%s detail = %q, want the uniform credential message", name, problem.Detail)
		}
		f.scanLeaks(t, rec)
	}
	// The two problems differ only in request_id.
	stripRequestID := func(body []byte) string {
		var decoded map[string]any
		if err := json.Unmarshal(body, &decoded); err != nil {
			t.Fatalf("decode problem: %v", err)
		}
		delete(decoded, "request_id")
		out, _ := json.Marshal(decoded)
		return string(out)
	}
	if stripRequestID(wrong.Body.Bytes()) != stripRequestID(unknown.Body.Bytes()) {
		t.Errorf("credential failures differ:\nwrong:   %s\nunknown: %s", wrong.Body.String(), unknown.Body.String())
	}
	var sessions int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM user_sessions`).Scan(&sessions); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if sessions != 0 {
		t.Errorf("sessions = %d after failed logins, want 0", sessions)
	}
}

func TestLoginRejectsMissingFieldsOnTheMatchingField(t *testing.T) {
	f := newAuthFixture(t)
	rec := f.request(http.MethodPost, "/api/v1/auth/login", `{}`, nil)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422 (%s)", rec.Code, rec.Body.String())
	}
	problem := decodeProblemDocument(t, rec, httpapi.CodeValidationFailed)
	locations := map[string]bool{}
	for _, field := range problem.Errors {
		locations[field["location"]] = true
	}
	for _, want := range []string{"body.email", "body.password"} {
		if !locations[want] {
			t.Errorf("errors = %v, want a field error at %s", problem.Errors, want)
		}
	}

	longEmail := strings.Repeat("a", 250) + "@example.com"
	rec = f.request(http.MethodPost, "/api/v1/auth/login",
		loginJSON(t, longEmail, f.password), nil)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("long email status = %d, want 422 (%s)", rec.Code, rec.Body.String())
	}
	problem = decodeProblemDocument(t, rec, httpapi.CodeValidationFailed)
	if len(problem.Errors) != 1 || problem.Errors[0]["location"] != "body.email" || problem.Errors[0]["message"] != "expected length <= 254" {
		t.Errorf("long email errors = %v, want one length error at body.email", problem.Errors)
	}
}

func TestUsersMeAndLogoutRequireTheSessionCookie(t *testing.T) {
	f := newAuthFixture(t)
	unauth := f.request(http.MethodGet, "/api/v1/users/me", "", nil)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /users/me status = %d, want 401", unauth.Code)
	}
	decodeProblemDocument(t, unauth, httpapi.CodeUnauthenticated)

	cookie := f.loginCookie(t)
	me := f.request(http.MethodGet, "/api/v1/users/me", "", map[string]string{"Cookie": cookie})
	if me.Code != http.StatusOK {
		t.Fatalf("authenticated /users/me status = %d, want 200 (%s)", me.Code, me.Body.String())
	}
	var user map[string]any
	if err := json.Unmarshal(me.Body.Bytes(), &user); err != nil {
		t.Fatalf("decode /users/me: %v", err)
	}
	if user["id"] != f.userID || user["email"] != "ada@example.com" || user["name"] != "Ada Lovelace" || user["is_instance_admin"] != true {
		t.Errorf("/users/me body = %v, want own ID, name, email and Instance Admin flag", user)
	}

	// The session token must never authenticate as a Bearer credential.
	sessionValue := strings.TrimPrefix(cookie, f.cookieName+"=")
	bearer := f.request(http.MethodGet, "/api/v1/users/me", "", map[string]string{
		"Authorization": "Bearer " + sessionValue,
	})
	if bearer.Code != http.StatusUnauthorized {
		t.Errorf("Bearer session token /users/me status = %d, want 401", bearer.Code)
	}

	logout := f.request(http.MethodPost, "/api/v1/auth/logout", "", map[string]string{"Cookie": cookie})
	if logout.Code != http.StatusNoContent {
		t.Fatalf("logout status = %d, want 204 (%s)", logout.Code, logout.Body.String())
	}
	cleared := logout.Result().Cookies()
	if len(cleared) != 1 || cleared[0].Name != "__Host-scytale_session" || cleared[0].MaxAge >= 0 || cleared[0].Value != "" {
		t.Errorf("logout Set-Cookie = %+v, want a cleared __Host-scytale_session cookie", cleared)
	}
	after := f.request(http.MethodGet, "/api/v1/users/me", "", map[string]string{"Cookie": cookie})
	if after.Code != http.StatusUnauthorized {
		t.Errorf("/users/me after logout status = %d, want 401", after.Code)
	}
	logouts := 0
	for _, row := range testaudit.Rows(t, f.pool) {
		if row.EventType == "user.logout" && row.Outcome == "success" {
			logouts++
		}
	}
	if logouts != 1 {
		t.Errorf("user.logout rows = %d, want 1", logouts)
	}
}

func TestCrossOriginProtectionCoversUnsafeMethodsIncludingLogin(t *testing.T) {
	f := newAuthFixtureWith(t, false, "https://scytale.example.com", []string{"http://localhost:5173"})
	body := loginJSON(t, "ada@example.com", f.password)

	t.Run("evil origin cannot log in", func(t *testing.T) {
		rec := f.request(http.MethodPost, "/api/v1/auth/login", body, map[string]string{
			"Origin":         "https://evil.example",
			"Sec-Fetch-Site": "cross-site",
		})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (%s)", rec.Code, rec.Body.String())
		}
		decodeProblemDocument(t, rec, httpapi.CodeForbidden)
		if strings.Contains(rec.Body.String(), "evil.example") {
			t.Errorf("response echoes the Origin: %s", rec.Body.String())
		}
		if len(rec.Result().Cookies()) != 0 {
			t.Error("cross-origin login refusal set a cookie")
		}
		var sessions int
		if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM user_sessions`).Scan(&sessions); err != nil {
			t.Fatalf("count sessions: %v", err)
		}
		if sessions != 0 {
			t.Errorf("sessions = %d after refused cross-origin login, want 0", sessions)
		}
	})

	t.Run("public URL origin is trusted", func(t *testing.T) {
		rec := f.request(http.MethodPost, "/api/v1/auth/login", body, map[string]string{
			"Origin":         "https://scytale.example.com",
			"Sec-Fetch-Site": "cross-site",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
		}
	})

	t.Run("configured trusted origin is trusted", func(t *testing.T) {
		rec := f.request(http.MethodPost, "/api/v1/auth/login", body, map[string]string{
			"Origin":         "http://localhost:5173",
			"Sec-Fetch-Site": "cross-site",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
		}
	})

	t.Run("evil origin cannot log out", func(t *testing.T) {
		cookie := f.loginCookie(t)
		rec := f.request(http.MethodPost, "/api/v1/auth/logout", "", map[string]string{
			"Cookie":         cookie,
			"Origin":         "https://evil.example",
			"Sec-Fetch-Site": "cross-site",
		})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 (%s)", rec.Code, rec.Body.String())
		}
		still := f.request(http.MethodGet, "/api/v1/users/me", "", map[string]string{"Cookie": cookie})
		if still.Code != http.StatusOK {
			t.Errorf("session was ended by a cross-origin logout: /users/me status = %d", still.Code)
		}
	})

	t.Run("every unsafe method is checked", func(t *testing.T) {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			rec := f.request(method, "/api/v1/unknown", "", map[string]string{
				"Origin":         "https://evil.example",
				"Sec-Fetch-Site": "cross-site",
			})
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s with cross-site origin status = %d, want 403", method, rec.Code)
			}
		}
	})

	t.Run("same-site request without Origin is a non-browser caller", func(t *testing.T) {
		rec := f.request(http.MethodPost, "/api/v1/auth/login", body, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (%s)", rec.Code, rec.Body.String())
		}
	})
}

// concreteTestPath replaces every path template parameter with a valid UUID so
// the operation reaches authentication instead of being skipped.
func concreteTestPath(pattern string) string {
	segments := strings.Split(pattern, "/")
	for i, segment := range segments {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			segments[i] = "0192f3a4-5b6c-7d8e-9f00-112233445566"
		}
	}
	return strings.Join(segments, "/")
}

func TestProtectedOperationsRejectCallersWithoutCredentials(t *testing.T) {
	f := newAuthFixture(t)
	protected := 0
	for _, info := range f.api.Operations() {
		if info.Auth == httpapi.AuthPublic {
			continue
		}
		protected++
		path := concreteTestPath(info.Path)
		req := httptest.NewRequest(info.Method, path, nil)
		rec := httptest.NewRecorder()
		f.api.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without credentials status = %d, want 401", info.Method, path, rec.Code)
			continue
		}
		decodeProblemDocument(t, rec, httpapi.CodeUnauthenticated)
	}
	if protected < 2 {
		t.Errorf("protected operations = %d, want at least logout and users/me", protected)
	}
}

func TestHEADResolvesGETOperationsWithoutBypassingAuthentication(t *testing.T) {
	f := newAuthFixture(t)
	rec := f.request(http.MethodHead, "/api/v1/users/me", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated HEAD /api/v1/users/me status = %d, want 401 (HEAD bypassed auth)", rec.Code)
	}
	decodeProblemDocument(t, rec, httpapi.CodeUnauthenticated)

	cookie := f.loginCookie(t)
	rec = f.request(http.MethodHead, "/api/v1/users/me", "", map[string]string{"Cookie": cookie})
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated HEAD /api/v1/users/me status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}

	server := httptest.NewServer(f.api)
	t.Cleanup(server.Close)
	client := server.Client()
	request := func(method string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+"/api/v1/users/me", nil)
		if err != nil {
			t.Fatalf("new %s request: %v", method, err)
		}
		req.Header.Set("Cookie", cookie)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s /api/v1/users/me: %v", method, err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}
	getResp := request(http.MethodGet)
	getBody, err := io.ReadAll(getResp.Body)
	if err != nil {
		t.Fatalf("read GET /api/v1/users/me body: %v", err)
	}
	if getResp.StatusCode != http.StatusOK || len(getBody) == 0 {
		t.Fatalf("GET /api/v1/users/me = %d %q, want 200 with a body", getResp.StatusCode, getBody)
	}
	headResp := request(http.MethodHead)
	headBody, err := io.ReadAll(headResp.Body)
	if err != nil {
		t.Fatalf("read HEAD /api/v1/users/me body: %v", err)
	}
	if headResp.StatusCode != getResp.StatusCode {
		t.Errorf("HEAD status = %d, want GET status %d", headResp.StatusCode, getResp.StatusCode)
	}
	if len(headBody) != 0 {
		t.Errorf("HEAD body = %q, want no body", headBody)
	}
	if headResp.Header.Get("Content-Type") != getResp.Header.Get("Content-Type") {
		t.Errorf("HEAD Content-Type = %q, want GET Content-Type %q", headResp.Header.Get("Content-Type"), getResp.Header.Get("Content-Type"))
	}

	// Public GET operations still answer HEAD without credentials.
	publicReq, err := http.NewRequest(http.MethodHead, server.URL+"/livez", nil)
	if err != nil {
		t.Fatalf("new HEAD /livez request: %v", err)
	}
	publicResp, err := client.Do(publicReq)
	if err != nil {
		t.Fatalf("HEAD /livez: %v", err)
	}
	defer func() { _ = publicResp.Body.Close() }()
	if publicResp.StatusCode != http.StatusOK {
		t.Errorf("public HEAD /livez status = %d, want 200", publicResp.StatusCode)
	}
}

func TestTrustedOriginsAreCanonicalizedAndDefaultPortsDropped(t *testing.T) {
	f := newAuthFixtureWith(t, false,
		"https://Scytale.Example.Com:443",
		[]string{"HTTP://Localhost:5173", "http://LOCALHOST:80", "https://[2001:DB8::1]:443"},
	)
	body := loginJSON(t, "ada@example.com", f.password)
	for _, tc := range []struct {
		name   string
		origin string
		want   int
	}{
		{name: "public URL uppercase host and explicit default port", origin: "https://scytale.example.com", want: http.StatusOK},
		{name: "trusted origin uppercase scheme and non-default port", origin: "http://localhost:5173", want: http.StatusOK},
		{name: "trusted origin explicit default port", origin: "http://localhost", want: http.StatusOK},
		{name: "trusted IPv6 origin explicit default port", origin: "https://[2001:db8::1]", want: http.StatusOK},
		{name: "untrusted non-default port", origin: "http://localhost:5174", want: http.StatusForbidden},
		{name: "untrusted different IPv6 port", origin: "https://[2001:db8::1]:8443", want: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.request(http.MethodPost, "/api/v1/auth/login", body, map[string]string{
				"Origin":         tc.origin,
				"Sec-Fetch-Site": "cross-site",
			})
			if rec.Code != tc.want {
				t.Errorf("Origin %s status = %d, want %d (%s)", tc.origin, rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}
