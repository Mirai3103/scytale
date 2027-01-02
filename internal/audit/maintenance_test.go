package audit_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/testdb"
)

func TestTickRunsTheMaintenanceHookAfterPartitions(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t, testdb.URL(t))
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	calls := 0
	var partitionsBeforeHook int
	service := audit.New(pool, audit.Options{
		Now: func() time.Time { return now },
		Maintenance: func(ctx context.Context) error {
			calls++
			// Partition maintenance has already committed by the time the hook
			// runs, so the current month's partition exists here.
			var exists bool
			if err := pool.QueryRow(ctx, `SELECT to_regclass('audit_log_2026_04') IS NOT NULL`).Scan(&exists); err != nil {
				return err
			}
			if exists {
				partitionsBeforeHook++
			}
			return nil
		},
	})
	if err := service.Tick(ctx); err != nil {
		t.Fatalf("Tick() error = %v", err)
	}
	if calls != 1 {
		t.Errorf("maintenance calls = %d after one Tick, want 1", calls)
	}
	if partitionsBeforeHook != 1 {
		t.Error("maintenance ran before partition maintenance created the current partition")
	}
}

func TestTickReportsMaintenanceFailureAfterStillMaintainingPartitions(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t, testdb.URL(t))
	now := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	boom := errors.New("session cleanup failed")
	service := audit.New(pool, audit.Options{
		Now:         func() time.Time { return now },
		Maintenance: func(context.Context) error { return boom },
	})
	err := service.Tick(ctx)
	if !errors.Is(err, boom) {
		t.Fatalf("Tick() error = %v, want the maintenance error", err)
	}
	if !strings.Contains(err.Error(), "maintenance") {
		t.Errorf("Tick() error = %q, want it to name maintenance", err)
	}
	var exists bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('audit_log_2026_04') IS NOT NULL`).Scan(&exists); err != nil {
		t.Fatalf("check partition: %v", err)
	}
	if !exists {
		t.Error("partition maintenance did not run when the maintenance hook failed")
	}
}
