package postgres_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/testdb"
)

func TestMigrateBringsEmptyDatabaseToCurrentSchema(t *testing.T) {
	ctx := context.Background()
	databaseURL := testdb.EmptyURL(t)
	pool, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)

	current, err := postgres.SchemaCurrent(ctx, pool)
	if err != nil {
		t.Fatalf("SchemaCurrent() on empty database error = %v", err)
	}
	if current {
		t.Fatal("SchemaCurrent() on empty database = true, want false")
	}

	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}

	current, err = postgres.SchemaCurrent(ctx, pool)
	if err != nil {
		t.Fatalf("SchemaCurrent() after migration error = %v", err)
	}
	if !current {
		t.Fatal("SchemaCurrent() after migration = false, want true")
	}

	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("second Migrate() error = %v, want idempotent", err)
	}
}

func TestMigrateAcceptsPoolOnlyOptionsInDatabaseURL(t *testing.T) {
	ctx := context.Background()
	databaseURL := testdb.EmptyURL(t)
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	databaseURL += separator + "pool_max_conns=3"

	pool, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate() with pool-only option error = %v", err)
	}
	current, err := postgres.SchemaCurrent(ctx, pool)
	if err != nil {
		t.Fatalf("SchemaCurrent() error = %v", err)
	}
	if !current {
		t.Fatal("SchemaCurrent() = false after migration, want true")
	}
}

func TestEmptyDatabaseIsNotCurrent(t *testing.T) {
	ctx := context.Background()
	pool := testdb.OpenEmpty(t)
	current, err := postgres.SchemaCurrent(ctx, pool)
	if err != nil {
		t.Fatalf("SchemaCurrent() error = %v", err)
	}
	if current {
		t.Fatal("SchemaCurrent() = true on empty database, want false")
	}
}
