package auditest_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/auditest"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/jackc/pgx/v5/pgxpool"
)

const setupUserID = "0192f3a4-5b6c-7d8e-9f00-112233445566"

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

// runRegisteredCase runs one registered failure case: Setup first (with Audit
// Event inserts still working), then ForceInsertFailure, then Run must fail
// with the forced Audit Event insert error and Verify must confirm the
// rollback. It returns an error instead of calling t.Fatal so tests can prove
// that setup errors, failures before the audit insert and false passes are
// rejected.
func runRegisteredCase(t *testing.T, eventType audit.EventType, entry auditest.Entry) error {
	t.Helper()
	ctx := context.Background()
	databaseURL := testdb.URL(t)
	pool := openPool(t, databaseURL)
	env := auditest.Env{T: t, Pool: pool, DatabaseURL: databaseURL}
	// The server ensures current and future partitions during startup; do the
	// same before Setup so setup producers can write Audit Events.
	if err := audit.New(pool, audit.Options{}).EnsurePartitions(ctx); err != nil {
		return fmt.Errorf("ensure partitions for %s: %w", eventType, err)
	}
	if entry.Setup != nil {
		if err := entry.Setup(ctx, env); err != nil {
			return fmt.Errorf("setup for %s failed before Audit Event inserts were forced to fail: %w", eventType, err)
		}
	}
	auditest.ForceInsertFailure(t, pool, eventType)
	runErr := entry.Run(ctx, env)
	if runErr == nil {
		return fmt.Errorf("%s: change succeeded although the audit insert was forced to fail; want the change to fail closed", eventType)
	}
	if !auditest.IsForcedInsertFailure(runErr, eventType) {
		return fmt.Errorf("%s: change failed without reaching its forced Audit Event insert failure: %w", eventType, runErr)
	}
	if err := entry.Verify(ctx, env); err != nil {
		return fmt.Errorf("%s: verify rollback: %w", eventType, err)
	}
	return nil
}

func TestAuditedChangeFailureSuiteRollsBackEveryRegisteredChange(t *testing.T) {
	registeredCases := 0
	for eventType, entry := range auditest.Registry {
		if entry.Pending {
			continue
		}
		registeredCases++
		t.Run(string(eventType), func(t *testing.T) {
			if err := runRegisteredCase(t, eventType, entry); err != nil {
				t.Fatal(err)
			}
		})
	}
	if registeredCases == 0 {
		t.Fatal("no audited change has a registered failure case")
	}
}

func TestAuditedChangeFailureSuiteRunsSetupBeforeArmingInsertFailure(t *testing.T) {
	var setupRows int
	entry := auditest.Entry{
		Setup: func(ctx context.Context, env auditest.Env) error {
			svc := audit.New(env.Pool, audit.Options{})
			tx, err := env.Pool.Begin(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback(ctx) }()
			event := audit.UserLogout{Snapshot: audit.Snapshot{
				Outcome:    audit.OutcomeSuccess,
				Scope:      audit.Scope{Kind: audit.ScopeInstance},
				Actor:      audit.Actor{Kind: audit.ActorUser, ID: setupUserID, Name: "ada@example.com"},
				Target:     audit.Target{ID: setupUserID, Name: "ada@example.com"},
				Credential: audit.CredentialWebSession,
			}}
			if err := svc.WriteChange(ctx, tx, event); err != nil {
				return fmt.Errorf("setup could not write an Audit Event: %w", err)
			}
			if err := tx.Commit(ctx); err != nil {
				return err
			}
			setupRows = len(testaudit.Rows(env.T, env.Pool))
			return nil
		},
		Run: func(ctx context.Context, env auditest.Env) error {
			// Write a real Audit Event so the failure comes from the forced
			// trigger, exactly as a registered producer's does.
			svc := audit.New(env.Pool, audit.Options{})
			tx, err := env.Pool.Begin(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback(ctx) }()
			event := audit.UserLogout{Snapshot: audit.Snapshot{
				Outcome:    audit.OutcomeSuccess,
				Scope:      audit.Scope{Kind: audit.ScopeInstance},
				Actor:      audit.Actor{Kind: audit.ActorUser, ID: setupUserID, Name: "ada@example.com"},
				Target:     audit.Target{ID: setupUserID, Name: "ada@example.com"},
				Credential: audit.CredentialWebSession,
			}}
			return svc.WriteChange(ctx, tx, event)
		},
		Verify: func(ctx context.Context, env auditest.Env) error {
			if rows := testaudit.Rows(env.T, env.Pool); len(rows) != setupRows {
				return fmt.Errorf("audit rows after failed change = %d, want the %d setup rows", len(rows), setupRows)
			}
			return nil
		},
	}
	if err := runRegisteredCase(t, audit.TypeUserLogout, entry); err != nil {
		t.Fatal(err)
	}
	if setupRows != 1 {
		t.Fatalf("setup wrote %d Audit Events, want 1", setupRows)
	}
}

func TestAuditedChangeFailureSuiteRejectsFailuresBeforeTheAuditInsert(t *testing.T) {
	earlyErr := errors.New("change failed during validation before the audit insert")
	verifyCalled := false
	entry := auditest.Entry{
		Run: func(context.Context, auditest.Env) error { return earlyErr },
		Verify: func(context.Context, auditest.Env) error {
			verifyCalled = true
			return nil
		},
	}
	err := runRegisteredCase(t, audit.TypeUserLogout, entry)
	if !errors.Is(err, earlyErr) {
		t.Fatalf("runRegisteredCase() error = %v, want it to wrap the early failure", err)
	}
	if !strings.Contains(err.Error(), "forced Audit Event insert failure") {
		t.Errorf("runRegisteredCase() error = %q, want it to name the missing forced failure", err)
	}
	if verifyCalled {
		t.Error("Verify was called after a failure that was not the forced audit insert")
	}
}

func TestAuditedChangeFailureSuiteSetupErrorFailsInsteadOfCountingAsRollback(t *testing.T) {
	setupErr := errors.New("setup failed")
	runCalled := false
	verifyCalled := false
	entry := auditest.Entry{
		Setup: func(context.Context, auditest.Env) error { return setupErr },
		Run: func(context.Context, auditest.Env) error {
			runCalled = true
			return errors.New("change failed")
		},
		Verify: func(context.Context, auditest.Env) error {
			verifyCalled = true
			return nil
		},
	}
	err := runRegisteredCase(t, audit.TypeUserLogout, entry)
	if !errors.Is(err, setupErr) {
		t.Fatalf("runRegisteredCase() error = %v, want the setup error", err)
	}
	if !strings.Contains(err.Error(), "setup") {
		t.Errorf("runRegisteredCase() error = %q, want it to name the setup failure", err)
	}
	if runCalled {
		t.Error("Run was called after Setup failed; a setup failure must not be counted as a rolled-back change")
	}
	if verifyCalled {
		t.Error("Verify was called after Setup failed")
	}
}

// TestForceInsertFailureOnlyFailsTheChosenEvent proves the failure trigger is
// scoped to one Audit Event type: a producer that writes another type first
// (bootstrap writes organization.created before instance.bootstrapped) still
// reaches the event under test, and only that insert fails.
func TestForceInsertFailureOnlyFailsTheChosenEvent(t *testing.T) {
	ctx := context.Background()
	databaseURL := testdb.URL(t)
	pool := openPool(t, databaseURL)
	if err := audit.New(pool, audit.Options{}).EnsurePartitions(ctx); err != nil {
		t.Fatalf("ensure partitions: %v", err)
	}
	auditest.ForceInsertFailure(t, pool, audit.TypeInstanceBootstrapped)
	service := audit.New(pool, audit.Options{})

	organizationID := "0192f3a4-5b6c-7d8e-9f00-112233445566"
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin organization transaction: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := service.WriteChange(ctx, tx, audit.OrganizationCreated{
		Snapshot: audit.Snapshot{
			Outcome: audit.OutcomeSuccess,
			Scope:   audit.Scope{Kind: audit.ScopeInstance},
			Actor:   audit.Actor{Kind: audit.ActorServerOperator},
			Target:  audit.Target{ID: organizationID, Name: "Acme Corp"},
		},
		Slug: "acme-corp",
	}); err != nil {
		t.Fatalf("organization.created insert should not be forced to fail: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit organization.created: %v", err)
	}

	tx2, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin bootstrap transaction: %v", err)
	}
	defer func() { _ = tx2.Rollback(ctx) }()
	err = service.WriteChange(ctx, tx2, audit.InstanceBootstrapped{
		Snapshot: audit.Snapshot{
			Outcome: audit.OutcomeSuccess,
			Scope:   audit.Scope{Kind: audit.ScopeInstance},
			Actor:   audit.Actor{Kind: audit.ActorServerOperator},
		},
	})
	if err == nil {
		t.Fatal("instance.bootstrapped insert succeeded, want the forced failure")
	}
	if !auditest.IsForcedInsertFailure(err, audit.TypeInstanceBootstrapped) {
		t.Fatalf("instance.bootstrapped error = %v, want the forced failure for instance.bootstrapped", err)
	}
	if auditest.IsForcedInsertFailure(err, audit.TypeOrganizationCreated) {
		t.Error("IsForcedInsertFailure() matched organization.created for an instance.bootstrapped failure")
	}
	if rows := testaudit.Rows(t, pool); len(rows) != 1 || rows[0].EventType != string(audit.TypeOrganizationCreated) {
		t.Fatalf("audit rows = %+v, want only the organization.created row", rows)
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

	pendingWithCase := maps.Clone(auditest.Registry)
	pendingWithCase[audit.TypeUserLogout] = auditest.Entry{
		Pending: true,
		Reason:  "not ready",
		Setup:   func(context.Context, auditest.Env) error { return nil },
	}

	if err := auditest.CheckRegistry(pendingWithCase); err == nil || !strings.Contains(err.Error(), string(audit.TypeUserLogout)) {
		t.Errorf("CheckRegistry() with a pending entry carrying Setup = %v, want an error naming the event", err)
	}
}
