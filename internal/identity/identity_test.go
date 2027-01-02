package identity_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/testdb"
)

func TestInitializedReadsStoredInstanceState(t *testing.T) {
	ctx := context.Background()
	databaseURL := testdb.URL(t)
	pool, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)
	service := identity.New(pool, identity.Options{})

	initialized, err := service.Initialized(ctx)
	if err != nil {
		t.Fatalf("Initialized() on fresh Instance error = %v", err)
	}
	if initialized {
		t.Fatal("Initialized() on fresh Instance = true, want false")
	}

	if _, err := pool.Exec(ctx, "UPDATE instance SET initialized_at = now()"); err != nil {
		t.Fatalf("claim Instance: %v", err)
	}
	initialized, err = service.Initialized(ctx)
	if err != nil {
		t.Fatalf("Initialized() on claimed Instance error = %v", err)
	}
	if !initialized {
		t.Fatal("Initialized() on claimed Instance = false, want true")
	}
}

func TestInitializedReturnsInstanceStateMissingWithoutRow(t *testing.T) {
	ctx := context.Background()
	databaseURL := testdb.URL(t)
	pool, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if _, err := pool.Exec(ctx, "DELETE FROM instance"); err != nil {
		t.Fatalf("delete Instance state: %v", err)
	}

	_, err = identity.New(pool, identity.Options{}).Initialized(ctx)
	if !errors.Is(err, identity.ErrInstanceStateMissing) {
		t.Fatalf("Initialized() error = %v, want ErrInstanceStateMissing", err)
	}
}

func TestInitializedReturnsInstanceStateMissingOnUnmigratedDatabase(t *testing.T) {
	ctx := context.Background()
	pool := testdb.OpenEmpty(t)

	_, err := identity.New(pool, identity.Options{}).Initialized(ctx)
	if !errors.Is(err, identity.ErrInstanceStateMissing) {
		t.Fatalf("Initialized() error = %v, want ErrInstanceStateMissing", err)
	}
}
