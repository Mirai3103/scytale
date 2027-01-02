package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Mirai3103/scytale/internal/httpapi"
	"github.com/Mirai3103/scytale/internal/webui"
)

const immutableCache = "public, max-age=31536000, immutable"

func webAssets() fstest.MapFS {
	return fstest.MapFS{
		"index.html": {
			Data: []byte(`<!doctype html><html><body><div id="root"></div><script type="module" src="/assets/app-abc123.js"></script></body></html>`),
		},
		"assets/app-abc123.js": {Data: []byte(`console.log("app");`)},
	}
}

func TestUISharesOriginWithAPIAndSetsSecurityHeaders(t *testing.T) {
	api := newTestAPI(func(opts *httpapi.Options) {
		opts.UI = webui.New(webAssets())
	})

	index := httptest.NewRecorder()
	api.ServeHTTP(index, httptest.NewRequest(http.MethodGet, "/", nil))
	if index.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", index.Code)
	}
	if got := index.Header().Get("Cache-Control"); got != "no-cache" {
		t.Errorf("GET / Cache-Control = %q, want no-cache", got)
	}
	assertSecurityHeaders(t, index)

	asset := httptest.NewRecorder()
	api.ServeHTTP(asset, httptest.NewRequest(http.MethodGet, "/assets/app-abc123.js", nil))
	if asset.Code != http.StatusOK {
		t.Fatalf("GET asset status = %d, want 200", asset.Code)
	}
	if got := asset.Header().Get("Cache-Control"); got != immutableCache {
		t.Errorf("GET asset Cache-Control = %q, want %q", got, immutableCache)
	}
	assertSecurityHeaders(t, asset)

	legacyRoute := httptest.NewRecorder()
	api.ServeHTTP(legacyRoute, httptest.NewRequest(http.MethodGet, "/orgs/abc/projects", nil))
	if legacyRoute.Code != http.StatusOK {
		t.Fatalf("GET client route status = %d, want 200", legacyRoute.Code)
	}
	if !strings.Contains(legacyRoute.Body.String(), `id="root"`) {
		t.Errorf("GET client route did not serve index.html: %q", legacyRoute.Body.String())
	}
	if got := legacyRoute.Header().Get("Cache-Control"); got != "no-cache" {
		t.Errorf("GET client route Cache-Control = %q, want no-cache", got)
	}
	assertSecurityHeaders(t, legacyRoute)
}

func TestUnknownAPIPathStaysProblemAndIsNotSwallowedByUI(t *testing.T) {
	api := newTestAPI(func(opts *httpapi.Options) {
		opts.UI = webui.New(webAssets())
	})

	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/does-not-exist", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET unknown API path status = %d, want 404", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
		t.Errorf("unknown API path Content-Type = %q, want application/problem+json", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("unknown API path Cache-Control = %q, want no-store", got)
	}
	if strings.Contains(rec.Body.String(), `id="root"`) {
		t.Errorf("unknown API path served index.html: %q", rec.Body.String())
	}
	assertSecurityHeaders(t, rec)

	status := httptest.NewRecorder()
	api.ServeHTTP(status, httptest.NewRequest(http.MethodPost, "/api/v1/instance/status", nil))
	if status.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/v1/instance/status status = %d, want 405", status.Code)
	}
}

func TestAPIResponsesAlsoCarrySecurityHeaders(t *testing.T) {
	api := newTestAPI(func(opts *httpapi.Options) {
		opts.UI = webui.New(webAssets())
	})
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/instance/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("API Cache-Control = %q, want no-store", got)
	}
	assertSecurityHeaders(t, rec)
}

func TestNonCanonicalUIPathIsProblemNotIndexHTML(t *testing.T) {
	api := newTestAPI(func(opts *httpapi.Options) {
		opts.UI = webui.New(webAssets())
	})
	for _, path := range []string{"/orgs//acme/projects", "/orgs/./projects", "/orgs/acme/../projects"} {
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s status = %d, want 404 (%s)", path, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
			t.Errorf("GET %s Content-Type = %q, want application/problem+json", path, got)
		}
		if strings.Contains(rec.Body.String(), `id="root"`) {
			t.Errorf("GET %s served index.html: %q", path, rec.Body.String())
		}
	}
}

func TestWithoutUIUnknownPathIsProblemJSON(t *testing.T) {
	api := newTestAPI()
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET / without UI status = %d, want 404", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
		t.Errorf("Content-Type = %q, want application/problem+json", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

func assertSecurityHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q, want no-referrer", got)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, directive := range []string{
		"default-src 'self'",
		"script-src 'self'",
		"style-src 'self' 'unsafe-inline'",
		"object-src 'none'",
		"base-uri 'self'",
		"frame-ancestors 'none'",
	} {
		if !strings.Contains(csp, directive) {
			t.Errorf("Content-Security-Policy = %q, missing %q", csp, directive)
		}
	}
	if strings.Contains(csp, "unsafe-eval") {
		t.Errorf("Content-Security-Policy allows eval: %q", csp)
	}
	if strings.Contains(csp, "http:") || strings.Contains(csp, "https:") {
		t.Errorf("Content-Security-Policy allows third-party origins: %q", csp)
	}
}
