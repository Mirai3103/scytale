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
// treated as a rolled-back change. Run then invokes the real producer with its
// own Audit Event insert forced to fail and must return the producer's error,
// and Verify checks that the change rolled back. A catalog event whose
// producer arrives in a later ticket is registered as Pending with the reason
// and no case; the producing ticket replaces it with a real case. CheckRegistry
// fails when a catalog change event has no entry at all, so a new audited
// change cannot be added to the catalog without being accounted for here.
package auditest

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/argon2"
)

// Env is what the failure suite hands to a registered case. Pool is connected
// to a fresh copy of the migrated test database. During Setup every Audit
// Event insert still works; from Run onwards inserts of the registered event
// type fail while other event types still insert.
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
	// It must return the producer's error (the rolled-back change), and the
	// suite requires that error to be the forced Audit Event insert failure for
	// this event type, so a producer that fails earlier cannot pass.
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
		Run:    runInstanceBootstrapped,
		Verify: verifyInstanceBootstrappedRolledBack,
	},
	audit.TypeOrganizationCreated: {
		Run:    runOrganizationCreated,
		Verify: verifyOrganizationCreatedRolledBack,
	},
	audit.TypeUserLogin: {
		Setup:  setupUserLogin,
		Run:    runUserLogin,
		Verify: verifyUserLoginRolledBack,
	},
	audit.TypeUserLockedOut: {
		Pending: true,
		Reason:  "producer arrives with sign-in lockout (identity)",
	},
	audit.TypeUserLogout: {
		Setup:  setupUserLogout,
		Run:    runUserLogout,
		Verify: verifyUserLogoutRolledBack,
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

// ForceInsertFailure makes inserts of eventType fail in this test's own
// database by installing a BEFORE INSERT row trigger on the partitioned
// audit_log parent. The trigger only raises for eventType, so a producer that
// writes another Audit Event first (bootstrap writes organization.created
// before instance.bootstrapped) still reaches the event under test, and the
// failure really happens on that event. PostgreSQL clones the trigger to
// existing and future partitions, so partition maintenance also fails when it
// tries to record audit_log.partition_dropped.
func ForceInsertFailure(t *testing.T, pool *pgxpool.Pool, eventType audit.EventType) {
	t.Helper()
	if strings.TrimSpace(string(eventType)) == "" {
		t.Fatal("install forced audit insert failure: event type is empty")
	}
	ctx := context.Background()
	statements := []string{
		`CREATE OR REPLACE FUNCTION audit_test_fail_insert() RETURNS trigger LANGUAGE plpgsql AS $$
		 BEGIN
		   IF NEW.event_type = TG_ARGV[0] THEN
		     RAISE EXCEPTION ` + sqlLiteral(forcedInsertFailurePrefix+"%") + `, NEW.event_type;
		   END IF;
		   RETURN NEW;
		 END $$`,
		`CREATE TRIGGER audit_test_fail_insert BEFORE INSERT ON audit_log
		 FOR EACH ROW EXECUTE FUNCTION audit_test_fail_insert(` + sqlLiteral(string(eventType)) + `)`,
	}
	for _, statement := range statements {
		if _, err := pool.Exec(ctx, statement); err != nil {
			t.Fatalf("install forced audit insert failure: %v", err)
		}
	}
}

// forcedInsertFailurePrefix begins the exception message the trigger installed
// by ForceInsertFailure raises for its event type. The trigger formats the
// message as this prefix followed by NEW.event_type.
const forcedInsertFailurePrefix = "audit insert forced to fail by the audited-change failure suite for "

// IsForcedInsertFailure reports whether err is the exception raised by the
// trigger ForceInsertFailure installed for eventType. The audited-change
// failure suite requires every registered case to fail with this error, so a
// producer that fails earlier (validation, lookup or miswiring) cannot pass as
// a rolled-back change.
func IsForcedInsertFailure(err error, eventType audit.EventType) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) &&
		pgErr.Code == "P0001" &&
		pgErr.Message == forcedInsertFailurePrefix+string(eventType)
}

// sqlLiteral quotes a string as a PostgreSQL string literal.
func sqlLiteral(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

// bootstrapAuditService returns the audit Service the producers write through.
// The failure suite forces the registered event's insert to fail after Setup,
// so the producer's transaction must roll back.
func bootstrapAuditService(env Env) *audit.Service {
	return audit.New(env.Pool, audit.Options{})
}

// runInstanceBootstrapped runs the real browser setup path, which claims the
// Instance, creates the User, Organization, Membership, web User Session and
// both Audit Events in one transaction. The forced failure on
// instance.bootstrapped must roll back the session too.
func runInstanceBootstrapped(ctx context.Context, env Env) error {
	auditService := bootstrapAuditService(env)
	const token = "auditest bootstrap token"
	service := identity.New(env.Pool, identity.Options{
		Audit:                  auditService,
		Tenancy:                tenancy.New(env.Pool, tenancy.Options{Audit: auditService}),
		BootstrapToken:         redact.New(token),
		BootstrapTokenRequired: true,
	})
	_, err := service.Setup(ctx, identity.SetupInput{
		Name:             "Ada Lovelace",
		Email:            "ada@example.com",
		Password:         redact.New("bootstrap password 1"),
		OrganizationName: "Acme Corp",
		BootstrapToken:   redact.New(token),
		RequestInfo:      identity.RequestInfo{RequestID: "auditest-setup"},
	})
	return err
}

func verifyInstanceBootstrappedRolledBack(ctx context.Context, env Env) error {
	var initializedIsNull bool
	if err := env.Pool.QueryRow(ctx, `SELECT initialized_at IS NULL FROM instance`).Scan(&initializedIsNull); err != nil {
		return fmt.Errorf("read Instance state: %w", err)
	}
	if !initializedIsNull {
		return errors.New("the Instance stayed claimed although the audit insert failed")
	}
	return requireEmptyBootstrapTables(ctx, env)
}

// runOrganizationCreated runs the real Organization creation producer inside a
// transaction; the audit insert for organization.created is forced to fail.
func runOrganizationCreated(ctx context.Context, env Env) error {
	auditService := bootstrapAuditService(env)
	service := tenancy.New(env.Pool, tenancy.Options{Audit: auditService})
	tx, err := env.Pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin organization transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = service.CreateOrganization(ctx, tx, tenancy.CreateOrganizationInput{
		Name:  "Acme Corp",
		Actor: audit.Actor{Kind: audit.ActorServerOperator},
	})
	return err
}

func verifyOrganizationCreatedRolledBack(ctx context.Context, env Env) error {
	return requireEmptyBootstrapTables(ctx, env)
}

// requireEmptyBootstrapTables checks that bootstrap and Organization creation
// left no rows behind after a failed Audit Event insert.
func requireEmptyBootstrapTables(ctx context.Context, env Env) error {
	for _, table := range []string{
		"users",
		"user_sessions",
		"organizations",
		"organization_roles",
		"organization_memberships",
		"organization_membership_roles",
	} {
		var count int
		if err := env.Pool.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&count); err != nil {
			return fmt.Errorf("count %s: %w", table, err)
		}
		if count != 0 {
			return fmt.Errorf("%s has %d rows after the failed audit insert; the change did not roll back", table, count)
		}
	}
	if rows := testaudit.Rows(env.T, env.Pool); len(rows) != 0 {
		return fmt.Errorf("found %d audit events after a failed audit insert, want 0", len(rows))
	}
	return nil
}

const (
	auditestUserEmail    = "ada@example.com"
	auditestUserPassword = "bootstrap password 1"
)

// newIdentityService builds the identity Service the login and logout failure
// cases exercise. Audit Event inserts still work until the suite arms the
// forced failure after Setup.
func newIdentityService(env Env) *identity.Service {
	auditService := audit.New(env.Pool, audit.Options{})
	return identity.New(env.Pool, identity.Options{
		Audit:   auditService,
		Tenancy: tenancy.New(env.Pool, tenancy.Options{Audit: auditService}),
	})
}

// bootstrapAuditestUser creates the Instance, User, Organization and Membership
// through the real bootstrap producer so a login has an account to verify.
func bootstrapAuditestUser(ctx context.Context, env Env) error {
	service := newIdentityService(env)
	_, err := service.Bootstrap(ctx, identity.BootstrapInput{
		Name:             "Ada Lovelace",
		Email:            auditestUserEmail,
		Password:         redact.New(auditestUserPassword),
		OrganizationName: "Acme Corp",
		Actor:            audit.Actor{Kind: audit.ActorServerOperator},
	})
	return err
}

// lowCostPasswordHash is a valid Argon2id PHC hash below the current
// parameters, so a successful login must rehash the password inside its
// transaction. The suite checks that the rehash rolls back with the failed
// audit insert.
func lowCostPasswordHash(password string) string {
	salt := make([]byte, 16)
	salt[0] = 0x5a
	key := argon2.IDKey([]byte(password), salt, 1, 32*1024, 1, 32)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		19, 32*1024, 1, 1,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
}

func setupUserLogin(ctx context.Context, env Env) error {
	if err := bootstrapAuditestUser(ctx, env); err != nil {
		return fmt.Errorf("bootstrap User for login failure case: %w", err)
	}
	if _, err := env.Pool.Exec(ctx, `UPDATE users SET password_hash = $2 WHERE email = $1`,
		auditestUserEmail, lowCostPasswordHash(auditestUserPassword)); err != nil {
		return fmt.Errorf("install low-cost password hash: %w", err)
	}
	return nil
}

func runUserLogin(ctx context.Context, env Env) error {
	_, err := newIdentityService(env).Login(ctx, identity.LoginInput{
		Email:       auditestUserEmail,
		Password:    redact.New(auditestUserPassword),
		RequestInfo: identity.RequestInfo{RequestID: "auditest-login"},
	})
	return err
}

func verifyUserLoginRolledBack(ctx context.Context, env Env) error {
	var sessions int
	if err := env.Pool.QueryRow(ctx, `SELECT count(*) FROM user_sessions`).Scan(&sessions); err != nil {
		return fmt.Errorf("count user sessions: %w", err)
	}
	if sessions != 0 {
		return fmt.Errorf("user_sessions has %d rows after the failed audit insert; the login did not roll back", sessions)
	}
	var passwordHash string
	if err := env.Pool.QueryRow(ctx, `SELECT password_hash FROM users WHERE email = $1`, auditestUserEmail).Scan(&passwordHash); err != nil {
		return fmt.Errorf("read password hash: %w", err)
	}
	if passwordHash != lowCostPasswordHash(auditestUserPassword) {
		return errors.New("password hash stayed rehashed after the failed audit insert; the login did not roll back")
	}
	rows := testaudit.Rows(env.T, env.Pool)
	if len(rows) != 2 {
		return fmt.Errorf("audit_log has %d rows after the failed login, want the 2 bootstrap rows", len(rows))
	}
	for _, row := range rows {
		if row.EventType == string(audit.TypeUserLogin) {
			return errors.New("found a user.login audit row after the failed insert")
		}
	}
	return nil
}

func setupUserLogout(ctx context.Context, env Env) error {
	if err := bootstrapAuditestUser(ctx, env); err != nil {
		return fmt.Errorf("bootstrap User for logout failure case: %w", err)
	}
	// This first session is intentionally left untouched. runUserLogout logs
	// in a second time, so verifyUserLogoutRolledBack proves Logout removes
	// only the session it was asked to end and leaves the other one intact.
	_, err := newIdentityService(env).Login(ctx, identity.LoginInput{
		Email:       auditestUserEmail,
		Password:    redact.New(auditestUserPassword),
		RequestInfo: identity.RequestInfo{RequestID: "auditest-logout-setup-login"},
	})
	return err
}

func runUserLogout(ctx context.Context, env Env) error {
	service := newIdentityService(env)
	result, err := service.Login(ctx, identity.LoginInput{
		Email:       auditestUserEmail,
		Password:    redact.New(auditestUserPassword),
		RequestInfo: identity.RequestInfo{RequestID: "auditest-logout-login"},
	})
	if err != nil {
		return fmt.Errorf("log in before logout: %w", err)
	}
	session, err := service.Authenticate(ctx, result.Token.Reveal())
	if err != nil {
		return fmt.Errorf("authenticate before logout: %w", err)
	}
	return service.Logout(ctx, identity.LogoutInput{
		Session:     session,
		RequestInfo: identity.RequestInfo{RequestID: "auditest-logout"},
	})
}

func verifyUserLogoutRolledBack(ctx context.Context, env Env) error {
	var sessions int
	if err := env.Pool.QueryRow(ctx, `SELECT count(*) FROM user_sessions`).Scan(&sessions); err != nil {
		return fmt.Errorf("count user sessions: %w", err)
	}
	if sessions != 2 {
		return fmt.Errorf("user_sessions has %d rows after the failed audit insert, want the 2 login sessions (logout did not delete)", sessions)
	}
	rows := testaudit.Rows(env.T, env.Pool)
	loginRows := 0
	for _, row := range rows {
		switch row.EventType {
		case string(audit.TypeUserLogout):
			return errors.New("found a user.logout audit row after the failed insert")
		case string(audit.TypeUserLogin):
			loginRows++
		}
	}
	if loginRows != 2 {
		return fmt.Errorf("user.login rows = %d, want 2 (setup and run logins)", loginRows)
	}
	return nil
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
