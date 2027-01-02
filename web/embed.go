// Package web holds the built single-page application embedded into the
// server binary.
package web

import "embed"

// Assets contains the frontend build output under dist/. The committed
// dist/.gitkeep keeps this embed valid without a frontend build; when
// dist/index.html is absent the server serves a short page saying the UI is
// not included.
//
//go:embed all:dist
var Assets embed.FS
