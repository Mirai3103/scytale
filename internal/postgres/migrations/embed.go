// Package migrations embeds Scytale's forward-only SQL migrations.
package migrations

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"sort"
)

// FS holds every goose SQL migration shipped in the server binary.
//
//go:embed *.sql
var FS embed.FS

// Hash returns a stable short digest of the embedded migration names and
// contents. Test databases include it in their template name so editing a
// migration creates a fresh template.
func Hash() (string, error) {
	names, err := fs.Glob(FS, "*.sql")
	if err != nil {
		return "", fmt.Errorf("list embedded migrations: %w", err)
	}
	sort.Strings(names)
	digest := sha256.New()
	for _, name := range names {
		data, err := fs.ReadFile(FS, name)
		if err != nil {
			return "", fmt.Errorf("read embedded migration %q: %w", name, err)
		}
		_, _ = fmt.Fprintf(digest, "%s\x00", name)
		_, _ = digest.Write(data)
		_, _ = digest.Write([]byte{0})
	}
	return hex.EncodeToString(digest.Sum(nil)[:8]), nil
}
