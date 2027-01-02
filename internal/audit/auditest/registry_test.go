package auditest_test

import (
	"context"
	"maps"
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/audit/auditest"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openPool(t *testing.T, databaseURL string) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	pool, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open test pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("ping test database: %v", err)
	}
	return pool
}

func TestAuditedChangeFailureSuiteRollsBackEveryRegisteredChange(t *testing.T) {
	registeredCases := 0
	for eventType, entry := range auditest.Registry {
		if entry.Pending {
			continue
		}
		registeredCases++
		t.Run(string(eventType), func(t *testing.T) {
			databaseURL := testdb.URL(t)
			pool := openPool(t, databaseURL)
			auditest.ForceInsertFailure(t, pool)
			env := auditest.Env{
				T:           t,
				Context:     context.Background(),
				Pool:        pool,
				DatabaseURL: databaseURL,
			}
			if err := entry.Run(env); err == nil {
				t.Fatal("change succeeded although the audit insert was forced to fail; want the change to fail closed")
			}
			if err := entry.Verify(env); err != nil {
				t.Fatalf("verify rollback: %v", err)
			}
		})
	}
	if registeredCases == 0 {
		t.Fatal("no audited change has a registered failure case")
	}
}

func TestAuditedChangeRegistryCoversTheCatalog(t *testing.T) {
	if err := auditest.CheckRegistry(auditest.Registry); err != nil {
		t.Fatalf("CheckRegistry(Registry) = %v, want nil", err)
	}

	changeTypes := audit.ChangeEventTypes()
	if len(changeTypes) == 0 {
		t.Fatal("ChangeEventTypes() returned no change events")
	}
	entry, ok := auditest.Registry[audit.TypeAuditPartitionDropped]
	if !ok || entry.Pending || entry.Run == nil || entry.Verify == nil {
		t.Fatalf("audit_log.partition_dropped has no real failure case: %+v", entry)
	}

	// The guard enumerates the catalog rather than a hard-coded list: removing
	// any catalog change event's entry must be reported by name.
	for _, eventType := range changeTypes {
		missing := maps.Clone(auditest.Registry)
		delete(missing, eventType)
		err := auditest.CheckRegistry(missing)
		if err == nil || !strings.Contains(err.Error(), string(eventType)) {
			t.Errorf("CheckRegistry() without %s = %v, want an error naming the event", eventType, err)
		}
	}

	extra := maps.Clone(auditest.Registry)
	extra[audit.EventType("unknown.event")] = auditest.Entry{Pending: true, Reason: "not a catalog event"}
	if err := auditest.CheckRegistry(extra); err == nil || !strings.Contains(err.Error(), "unknown.event") {
		t.Errorf("CheckRegistry() with an unknown event = %v, want an error naming it", err)
	}

	pendingWithoutReason := maps.Clone(auditest.Registry)
	pendingWithoutReason[audit.TypeUserLogout] = auditest.Entry{Pending: true}
	if err := auditest.CheckRegistry(pendingWithoutReason); err == nil || !strings.Contains(err.Error(), string(audit.TypeUserLogout)) {
		t.Errorf("CheckRegistry() with a pending entry without a reason = %v, want an error naming the event", err)
	}
}
