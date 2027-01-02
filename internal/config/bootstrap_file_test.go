package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadBootstrapFileIsBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(path, []byte(strings.Repeat("a", 1<<20)), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := readBootstrapFile(path)
	if err != nil {
		t.Fatalf("readBootstrapFile() error = %v", err)
	}
	if len(data) != maxBootstrapFileBytes+1 {
		t.Errorf("readBootstrapFile() read %d bytes, want the %d-byte cap plus one", len(data), maxBootstrapFileBytes)
	}

	if _, err := readBootstrapFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("readBootstrapFile() on a missing file error = nil, want an error")
	}
}
