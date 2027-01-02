package webui_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Mirai3103/scytale/internal/webui"
)

func builtFS() fstest.MapFS {
	return fstest.MapFS{
		"index.html": {
			Data: []byte(`<!doctype html><html><body><div id="root"></div><script type="module" src="/assets/app-abc123.js"></script></body></html>`),
		},
		"assets/app-abc123.js":  {Data: []byte(`console.log("app");`)},
		"assets/app-abc123.css": {Data: []byte("body{margin:0}")},
		"favicon.svg":           {Data: []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)},
	}
}

func request(handler http.Handler, method, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func TestWithoutBuildServesNotIncludedPage(t *testing.T) {
	handler := webui.New(fstest.MapFS{".gitkeep": {Data: nil}})
	if handler.Built() {
		t.Fatal("Built() = true for a filesystem without index.html")
	}
	for _, target := range []string{"/", "/orgs/1/projects"} {
		rec := request(handler, http.MethodGet, target)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", target, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
			t.Errorf("GET %s Content-Type = %q", target, got)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
			t.Errorf("GET %s Cache-Control = %q, want no-cache", target, got)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "not included") {
			t.Errorf("GET %s body does not say the UI is not included: %q", target, body)
		}
		if strings.Contains(body, "<script") {
			t.Errorf("GET %s placeholder has a script tag: %q", target, body)
		}
	}
}

func TestNilFilesystemServesNotIncludedPage(t *testing.T) {
	handler := webui.New(nil)
	if handler.Built() {
		t.Fatal("Built() = true for a nil filesystem")
	}
	if rec := request(handler, http.MethodGet, "/"); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "not included") {
		t.Fatalf("GET / = %d %q, want not-included page", rec.Code, rec.Body.String())
	}
}

func TestBuiltUIServesIndexAndHashedAssets(t *testing.T) {
	handler := webui.New(builtFS())
	if !handler.Built() {
		t.Fatal("Built() = false for a filesystem with index.html")
	}

	for _, target := range []string{"/", "/orgs/123/projects", "/no-such-page"} {
		rec := request(handler, http.MethodGet, target)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", target, rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
			t.Errorf("GET %s Cache-Control = %q, want no-cache", target, got)
		}
		if got := rec.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
			t.Errorf("GET %s Content-Type = %q, want text/html", target, got)
		}
		if !strings.Contains(rec.Body.String(), `id="root"`) {
			t.Errorf("GET %s did not serve index.html: %q", target, rec.Body.String())
		}
	}

	js := request(handler, http.MethodGet, "/assets/app-abc123.js")
	if js.Code != http.StatusOK {
		t.Fatalf("GET asset status = %d, want 200", js.Code)
	}
	if got := js.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Errorf("asset Cache-Control = %q, want immutable", got)
	}
	if got := js.Header().Get("Content-Type"); got != "text/javascript; charset=utf-8" {
		t.Errorf("asset Content-Type = %q, want text/javascript", got)
	}
	if js.Body.String() != `console.log("app");` {
		t.Errorf("asset body = %q", js.Body.String())
	}

	css := request(handler, http.MethodGet, "/assets/app-abc123.css")
	if got := css.Header().Get("Content-Type"); got != "text/css; charset=utf-8" {
		t.Errorf("css Content-Type = %q, want text/css", got)
	}
	if got := css.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Errorf("css Cache-Control = %q, want immutable", got)
	}

	favicon := request(handler, http.MethodGet, "/favicon.svg")
	if favicon.Code != http.StatusOK || favicon.Header().Get("Content-Type") != "image/svg+xml" {
		t.Fatalf("GET favicon = %d %q", favicon.Code, favicon.Header().Get("Content-Type"))
	}
	if got := favicon.Header().Get("Cache-Control"); got != "no-cache" {
		t.Errorf("favicon Cache-Control = %q, want no-cache", got)
	}
}

func TestMissingHashedAssetIsNotFoundNotIndex(t *testing.T) {
	handler := webui.New(builtFS())
	rec := request(handler, http.MethodGet, "/assets/missing-chunk.js")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET missing asset status = %d, want 404", rec.Code)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("missing asset Cache-Control = %q, want no-store", got)
	}
	if strings.Contains(rec.Body.String(), `id="root"`) {
		t.Errorf("missing asset served index.html: %q", rec.Body.String())
	}
}

func TestHeadAndUnsupportedMethods(t *testing.T) {
	handler := webui.New(builtFS())

	head := request(handler, http.MethodHead, "/")
	if head.Code != http.StatusOK || head.Body.Len() != 0 {
		t.Fatalf("HEAD / = %d body=%d bytes, want 200 with no body", head.Code, head.Body.Len())
	}
	if head.Header().Get("Content-Length") == "" {
		t.Error("HEAD / is missing Content-Length")
	}

	post := request(handler, http.MethodPost, "/")
	if post.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST / status = %d, want 405", post.Code)
	}
	if got := post.Header().Get("Allow"); got != "GET, HEAD" {
		t.Errorf("POST / Allow = %q, want GET, HEAD", got)
	}
}

func TestRequestBodyIsNeverReadForStaticFiles(t *testing.T) {
	handler := webui.New(builtFS())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Body = io.NopCloser(strings.NewReader("ignored"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
}
