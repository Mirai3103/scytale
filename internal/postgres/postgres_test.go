package postgres_test

import (
	"context"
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

	if err := postgres.Migrate(ctx, databaseURL); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}

	current, err = postgres.SchemaCurrent(ctx, pool)
	if err != nil {
		t.Fatalf("SchemaCurrent() after migration error = %v", err)
	}
	if !current {
		t.Fatal("SchemaCurrent() after migration = false, want true")
	}

	if err := postgres.Migrate(ctx, databaseURL); err != nil {
		t.Fatalf("second Migrate() error = %v, want idempotent", err)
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
