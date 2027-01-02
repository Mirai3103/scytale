package audit_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/jackc/pgx/v5/pgxpool"
)

const stallAdvisoryLockKey int64 = 777001

// installStallInsertTrigger blocks any audit_log insert targeting
// grace@example.com on stallAdvisoryLockKey until the test releases it.
func installStallInsertTrigger(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	_, err := pool.Exec(context.Background(), `
		CREATE OR REPLACE FUNCTION audit_test_stall_insert() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.target_name = 'grace@example.com' THEN
				PERFORM pg_advisory_lock(777001);
				PERFORM pg_advisory_unlock(777001);
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER audit_test_stall_insert BEFORE INSERT ON audit_log
		FOR EACH ROW EXECUTE FUNCTION audit_test_stall_insert();`)
	if err != nil {
		t.Fatalf("install stall insert trigger: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `
			DROP TRIGGER IF EXISTS audit_test_stall_insert ON audit_log;
			DROP FUNCTION IF EXISTS audit_test_stall_insert();`)
	})
}

func waitForBlockedInsert(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var waiting bool
		err := pool.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1
				FROM pg_locks l
				JOIN pg_database d ON d.oid = l.database
				WHERE l.locktype = 'advisory' AND NOT l.granted AND d.datname = current_database()
			)`).Scan(&waiting)
		if err != nil {
			t.Fatalf("read pg_locks: %v", err)
		}
		if waiting {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("stalled insert never blocked on the advisory lock")
}

func runWithTimeout(t *testing.T, name string, timeout time.Duration, fn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s error = %v", name, err)
		}
	case <-time.After(timeout):
		t.Fatalf("%s did not complete within %v while an unrelated key's insert was stalled", name, timeout)
	}
}

func TestStalledInsertDoesNotBlockOtherKeysTickOrShutdown(t *testing.T) {
	ctx := context.Background()
	svc, pool, _, logs := setupService(t, time.Date(2026, 1, 10, 10, 0, 10, 0, time.UTC), 365)
	installStallInsertTrigger(t, pool)

	holder, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock holder connection: %v", err)
	}
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_lock($1)`, stallAdvisoryLockKey); err != nil {
		holder.Release()
		t.Fatalf("take stall advisory lock: %v", err)
	}
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			if _, err := holder.Exec(ctx, `SELECT pg_advisory_unlock($1)`, stallAdvisoryLockKey); err != nil {
				t.Errorf("release stall advisory lock: %v", err)
			}
		})
	}

	unauthenticated := audit.Actor{Kind: audit.ActorUnauthenticated}
	stalledFailure := loginFailure(unauthenticated, audit.Target{ID: testUserID2, Name: "grace@example.com"}, "198.51.100.1")
	otherFailure := loginFailure(unauthenticated, audit.Target{Name: audit.TargetUnknownAccount}, "198.51.100.2")

	stalledDone := make(chan error, 1)
	go func() {
		stalledDone <- svc.WriteFailure(ctx, stalledFailure)
		close(stalledDone)
	}()
	defer func() {
		// Always release the stall and let the goroutine finish before pool
		// cleanup can close its connection.
		release()
		select {
		case err := <-stalledDone:
			_ = err
		case <-time.After(5 * time.Second):
		}
		holder.Release()
	}()

	waitForBlockedInsert(t, pool)

	// While the first insert for key A is stalled inside PostgreSQL, a repeat
	// for key A, a failure for unrelated key B, Tick and Shutdown must all
	// complete without waiting on the stalled database write.
	runWithTimeout(t, "same-key WriteFailure", 3*time.Second, func() error {
		return svc.WriteFailure(ctx, stalledFailure)
	})
	runWithTimeout(t, "unrelated-key WriteFailure", 3*time.Second, func() error {
		return svc.WriteFailure(ctx, otherFailure)
	})
	runWithTimeout(t, "Tick", 3*time.Second, func() error {
		return svc.Tick(ctx)
	})
	runWithTimeout(t, "Shutdown", 3*time.Second, func() error {
		svc.Shutdown(ctx)
		return nil
	})

	if strings.Contains(logs.String(), "audit event write failed") {
		t.Fatalf("logs = %s, want no write failure while the insert is only stalled", logs.String())
	}

	release()
	select {
	case err := <-stalledDone:
		if err != nil {
			t.Fatalf("stalled WriteFailure() error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stalled WriteFailure() did not finish after the stall was released")
	}

	// The retired in-flight bucket wrote its immediate row and, because a
	// repeat arrived while it was stalled, its summary exactly once.
	rows := requireRowCount(t, pool, 3)
	minute := time.Date(2026, 1, 10, 10, 0, 0, 0, time.UTC)
	var stalledImmediate, stalledSummary, otherImmediate int
	for _, row := range rows {
		switch row.TargetName {
		case "grace@example.com":
			if row.CollapsedMinute == nil {
				stalledImmediate++
				if row.RepeatCount != 1 {
					t.Errorf("stalled immediate row repeat_count = %d, want 1", row.RepeatCount)
				}
			} else {
				stalledSummary++
				if row.RepeatCount != 1 || !row.CollapsedMinute.Equal(minute) || !row.OccurredAt.Equal(minute) {
					t.Errorf("stalled summary row = %+v, want repeat_count 1 collapsed at %v", row, minute)
				}
			}
		case audit.TargetUnknownAccount:
			otherImmediate++
			if row.CollapsedMinute != nil || row.RepeatCount != 1 {
				t.Errorf("other-key row = %+v, want an immediate row", row)
			}
		default:
			t.Errorf("unexpected audit row %+v", row)
		}
	}
	if stalledImmediate != 1 || stalledSummary != 1 || otherImmediate != 1 {
		t.Fatalf("rows = %+v, want one stalled immediate, one stalled summary and one other-key immediate", rows)
	}
}
