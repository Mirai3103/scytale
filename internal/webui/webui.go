// Package webui serves the built single-page application from an embedded
// filesystem. It answers client-side routes with index.html, serves hashed
// assets with immutable caching and, when the frontend was not built into the
// binary, serves a short page saying the UI is not included.
package webui

import (
	"bytes"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

const (
	indexFile = "index.html"

	// cacheNoCache makes browsers revalidate index.html on every navigation so
	// a new build's hashed assets are picked up immediately.
	cacheNoCache = "no-cache"

	// cacheImmutable is for content-hashed files under assets/; they can never
	// change without a new name.
	cacheImmutable = "public, max-age=31536000, immutable"

	// notIncludedPage is served when the binary was built without the frontend.
	notIncludedPage = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Scytale</title>
</head>
<body>
<main>
<h1>Scytale</h1>
<p>The web UI is not included in this build of scytale-server.</p>
<p>Build the frontend and rebuild the server to include it.</p>
</main>
</body>
</html>
`
)

// UI serves the embedded single-page application.
type UI struct {
	files fs.FS
	index []byte
}

// New builds the UI handler from files rooted at the frontend build output.
// A nil filesystem or one without index.html means the UI was not built in;
// the handler then serves the "not included" page.
func New(files fs.FS) *UI {
	if files == nil {
		return &UI{}
	}
	index, err := fs.ReadFile(files, indexFile)
	if err != nil {
		return &UI{}
	}
	return &UI{files: files, index: index}
}

// Built reports whether index.html was present in the embedded filesystem.
func (u *UI) Built() bool {
	return u.files != nil
}

// ServeHTTP implements http.Handler.
func (u *UI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	if !u.Built() {
		u.writePage(w, r, []byte(notIncludedPage), cacheNoCache)
		return
	}

	requestPath := r.URL.Path
	if requestPath == "" {
		requestPath = "/"
	}
	name := strings.TrimPrefix(path.Clean("/"+requestPath), "/")
	if name == "" || name == indexFile || !fs.ValidPath(name) {
		u.writePage(w, r, u.index, cacheNoCache)
		return
	}
	if strings.HasPrefix(name, "assets/") {
		// A missing hashed asset is a real 404, never index.html: a stale chunk
		// must fail as a chunk load so the UI offers a reload.
		u.serveFile(w, r, name, cacheImmutable)
		return
	}
	if info, err := fs.Stat(u.files, name); err == nil && !info.IsDir() {
		u.serveFile(w, r, name, cacheNoCache)
		return
	}
	// Unknown client-side routes are handled by the SPA router.
	u.writePage(w, r, u.index, cacheNoCache)
}

func (u *UI) serveFile(w http.ResponseWriter, r *http.Request, name, cacheControl string) {
	data, err := fs.ReadFile(u.files, name)
	if err != nil {
		// A missing asset must never be cached, including a stale chunk after a
		// deployment.
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", contentType(name))
	w.Header().Set("Cache-Control", cacheControl)
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
}

func (u *UI) writePage(w http.ResponseWriter, r *http.Request, page []byte, cacheControl string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", cacheControl)
	http.ServeContent(w, r, indexFile, time.Time{}, bytes.NewReader(page))
}

// contentType maps the extensions a Vite build emits. Explicit values keep the
// response independent of the host's MIME database.
func contentType(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".json", ".map":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	case ".woff":
		return "font/woff"
	case ".woff2":
		return "font/woff2"
	case ".txt":
		return "text/plain; charset=utf-8"
	default:
		return "application/octet-stream"
	}
}
