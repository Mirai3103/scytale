// Package auditest holds the reusable audited-change failure suite: for every
// audited change in the Audit Event catalog, forcing the Audit Event insert to
// fail must roll the change back (nothing committed).
//
// It lives outside internal/audit so the audit module keeps its strict
// one-way import rule (ADR-0006): audited-change cases for producers in other
// modules (identity, tenancy) can be registered here without importing those
// modules into audit.
//
// Registry maps each catalog change event (a success event, per
// audit.ChangeEventTypes) to an Entry. A real entry may provide Setup, which
// runs before Audit Event inserts are forced to fail so the producer can reach
// the change under test (bootstrap, login and Organization creation may
// themselves write Audit Events); a setup error fails the suite and is never
// treated as a rolled-back change. Run then invokes the real producer with
// every Audit Event insert forced to fail and must return the producer's
// error, and Verify checks that the change rolled back. A catalog event whose
// producer arrives in a later ticket is registered as Pending with the reason
// and no case; the producing ticket replaces it with a real case. CheckRegistry
// fails when a catalog change event has no entry at all, so a new audited
// change cannot be added to the catalog without being accounted for here.
package auditest

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Env is what the failure suite hands to a registered case. Pool is connected
// to a fresh copy of the migrated test database. During Setup every Audit
// Event insert still works; from Run onwards every insert fails.
type Env struct {
	T           *testing.T
	Pool        *pgxpool.Pool
	DatabaseURL string
}

// Entry registers how the failure suite exercises one catalog change event.
type Entry struct {
	// Pending marks a catalog change event whose producer does not exist yet.
	// It must state Reason and must not carry Setup, Run or Verify. The ticket
	// that adds the producer replaces the Pending entry with a real case.
	Pending bool
	// Reason explains why a Pending event has no case yet.
	Reason string
	// Setup prepares the state the change needs before Audit Event inserts
	// are forced to fail. It may write Audit Events. Nil means no setup. A
	// setup error fails the test; it is never counted as a rolled-back change.
	Setup func(ctx context.Context, env Env) error
	// Run invokes the real producer with Audit Event inserts forced to fail.
	// It must return the producer's error (the rolled-back change).
	Run func(ctx context.Context, env Env) error
	// Verify checks that nothing from the change committed.
	Verify func(ctx context.Context, env Env) error
}

// Registry covers every catalog change event. Events without a producer yet
// are explicitly Pending; see the package comment for how later tickets add
// their cases.
var Registry = map[audit.EventType]Entry{
	audit.TypeAuditPartitionDropped: {
		Run:    runPartitionDropped,
		Verify: verifyPartitionDroppedRolledBack,
	},
	audit.TypeInstanceBootstrapped: {
		Pending: true,
		Reason:  "producer arrives with Instance bootstrap (identity)",
	},
	audit.TypeOrganizationCreated: {
		Pending: true,
		Reason:  "producer arrives with Instance bootstrap (tenancy)",
	},
	audit.TypeUserLogin: {
		Pending: true,
		Reason:  "producer arrives with User sign-in (identity)",
	},
	audit.TypeUserLockedOut: {
		Pending: true,
		Reason:  "producer arrives with sign-in lockout (identity)",
	},
	audit.TypeUserLogout: {
		Pending: true,
		Reason:  "producer arrives with User sign-in and sign-out (identity)",
	},
	audit.TypeUserPasswordChanged: {
		Pending: true,
		Reason:  "producer arrives with password change (identity)",
	},
	audit.TypeUserPasswordReset: {
		Pending: true,
		Reason:  "producer arrives with host password reset (identity)",
	},
}

// CheckRegistry reports every mismatch between the Audit Event catalog change
// events and a failure-suite registry: a catalog change event without an
// entry, a malformed entry, or an entry for an unknown or non-change event.
func CheckRegistry(entries map[audit.EventType]Entry) error {
	changeTypes := audit.ChangeEventTypes()
	changes := make(map[audit.EventType]struct{}, len(changeTypes))
	for _, eventType := range changeTypes {
		changes[eventType] = struct{}{}
	}
	var problems []string
	for _, eventType := range changeTypes {
		entry, ok := entries[eventType]
		if !ok {
			problems = append(problems, fmt.Sprintf("audit change event %s has no registered failure case", eventType))
			continue
		}
		if entry.Pending {
			if strings.TrimSpace(entry.Reason) == "" {
				problems = append(problems, fmt.Sprintf("pending audit change event %s must state why it has no case yet", eventType))
			}
			if entry.Setup != nil || entry.Run != nil || entry.Verify != nil {
				problems = append(problems, fmt.Sprintf("pending audit change event %s must not register Setup, Run or Verify", eventType))
			}
			continue
		}
		if entry.Run == nil || entry.Verify == nil {
			problems = append(problems, fmt.Sprintf("audit change event %s must register both Run and Verify", eventType))
		}
	}
	for eventType := range entries {
		if _, ok := changes[eventType]; !ok {
			problems = append(problems, fmt.Sprintf("registered failure case %s is not a catalog change event", eventType))
		}
	}
	if len(problems) == 0 {
		return nil
	}
	sort.Strings(problems)
	return errors.New(strings.Join(problems, "; "))
}

// ForceInsertFailure makes every Audit Event insert in this test's own
// database fail by installing a BEFORE INSERT row trigger on the partitioned
// audit_log parent. PostgreSQL clones the trigger to existing and future
// partitions, so partition maintenance also fails when it tries to record
// audit_log.partition_dropped.
func ForceInsertFailure(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	statements := []string{
		`CREATE OR REPLACE FUNCTION audit_test_fail_insert() RETURNS trigger LANGUAGE plpgsql AS $$
		 BEGIN
		   RAISE EXCEPTION 'audit insert forced to fail by the audited-change failure suite';
		 END $$`,
		`CREATE TRIGGER audit_test_fail_insert BEFORE INSERT ON audit_log
		 FOR EACH ROW EXECUTE FUNCTION audit_test_fail_insert()`,
	}
	for _, statement := range statements {
		if _, err := pool.Exec(ctx, statement); err != nil {
			t.Fatalf("install forced audit insert failure: %v", err)
		}
	}
}

func runPartitionDropped(ctx context.Context, env Env) error {
	now := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	svc := audit.New(env.Pool, audit.Options{
		Now:           func() time.Time { return now },
		RetentionDays: 30,
	})
	if err := svc.EnsurePartitions(ctx); err != nil {
		return fmt.Errorf("ensure partitions: %w", err)
	}
	now = time.Date(2026, 4, 15, 0, 0, 0, 0, time.UTC)
	return svc.Tick(ctx)
}

func verifyPartitionDroppedRolledBack(ctx context.Context, env Env) error {
	var exists bool
	if err := env.Pool.QueryRow(ctx, `SELECT to_regclass('audit_log_2026_01') IS NOT NULL`).Scan(&exists); err != nil {
		return fmt.Errorf("check expired partition: %w", err)
	}
	if !exists {
		return errors.New("expired partition audit_log_2026_01 was dropped although the audit insert failed; the drop was not rolled back")
	}
	if rows := testaudit.Rows(env.T, env.Pool); len(rows) != 0 {
		return fmt.Errorf("found %d audit events after a failed audit insert, want 0", len(rows))
	}
	return nil
}
