// Package migrations embeds Scytale's forward-only SQL migrations.
package migrations

import "embed"

// FS holds every goose SQL migration shipped in the server binary.
//
//go:embed *.sql
var FS embed.FS
