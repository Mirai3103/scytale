package testdb

import (
	"strings"
	"testing"
)

func TestMissingTestDatabaseURLIsAnError(t *testing.T) {
	t.Setenv("SCYTALE_TEST_DATABASE_URL", "")
	if _, err := baseURL(); err == nil {
		t.Fatal("baseURL() error = nil, want missing SCYTALE_TEST_DATABASE_URL error")
	} else if !strings.Contains(err.Error(), "SCYTALE_TEST_DATABASE_URL") {
		t.Errorf("error = %q, want it to name SCYTALE_TEST_DATABASE_URL", err)
	}
}
