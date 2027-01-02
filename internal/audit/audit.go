// Package audit owns the typed Audit Event catalog, transactional and failure
// writing, per-minute failure collapsing, monthly partitions, retention and
// ownership of the Audit Log table (ADR-0008).
//
// Events are append-only snapshots: the module exposes no update or delete
// API. Change events (outcome success) are written inside the caller's
// transaction with WriteChange; failure events are written separately with
// WriteFailure and collapse identical failures per minute. Dropping an expired
// month partition and recording audit_log.partition_dropped share one
// PostgreSQL transaction.
//
// The static INSERT query lives in the sqlc-generated nested package
// internal/audit/internal/db (ADR-0006). Dynamic DDL (CREATE TABLE ...
// PARTITION OF, DROP TABLE), advisory locks and pg_catalog reads stay inline
// in partition.go because sqlc cannot generate them. The module imports pgx
// directly; it does not import internal/postgres or other domain modules.
package audit

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ActorKind identifies what kind of Audit Actor originated an Audit Event.
type ActorKind string

const (
	// ActorUser is a User acting in their own session.
	ActorUser ActorKind = "user"
	// ActorMachineIdentity is a Machine Identity acting with an Access Token.
	ActorMachineIdentity ActorKind = "machine_identity"
	// ActorServerOperator is a person running a host command.
	ActorServerOperator ActorKind = "server_operator"
	// ActorSystem is Scytale acting on its own, such as the partition timer.
	ActorSystem ActorKind = "system"
	// ActorUnauthenticated is a caller with no authenticated identity, such as
	// web setup or a failed login.
	ActorUnauthenticated ActorKind = "unauthenticated"
)

// Actor is the Audit Actor recorded on an event. ID and Name are snapshot
// values: ID is the User or Machine Identity UUID, Name is the display name or
// email at the time. Server Operator, System and Unauthenticated actors carry
// no ID or Name.
type Actor struct {
	Kind ActorKind
	ID   string
	Name string
}

// Outcome is whether the action succeeded or failed (or was refused).
type Outcome string

const (
	// OutcomeSuccess records an action that happened (including login and
	// logout). Success events are changes: they commit with the change they
	// describe and are never collapsed.
	OutcomeSuccess Outcome = "success"
	// OutcomeFailure records a refused or failed attempt. Failure events are
	// written separately and identical failures collapse per minute.
	OutcomeFailure Outcome = "failure"
)

// ScopeKind is the single scope an Audit Event belongs to.
type ScopeKind string

const (
	// ScopeInstance is visible to Instance Admins only.
	ScopeInstance ScopeKind = "instance"
	// ScopeOrganization is visible to the Organization (Organization
	// audit_log:read includes all of its Projects' Audit Events) and, after
	// the Organization is deleted, to Instance Admins.
	ScopeOrganization ScopeKind = "organization"
	// ScopeProject is visible to the Project and to its parent Organization's
	// audit_log:read holders, and to Instance Admins after the Organization is
	// deleted.
	ScopeProject ScopeKind = "project"
)

// Scope names the one Instance, Organization or Project an event belongs to.
// Instance scope carries no IDs, Organization scope carries OrganizationID
// only, and Project scope carries both IDs.
type Scope struct {
	Kind           ScopeKind
	OrganizationID string
	ProjectID      string
}

// CredentialType is the credential a Principal authenticated with, when any.
type CredentialType string

const (
	// CredentialWebSession is a browser User Session.
	CredentialWebSession CredentialType = "web_session"
	// CredentialCLISession is a CLI User Session.
	CredentialCLISession CredentialType = "cli_session"
	// CredentialAccessToken is a Machine Identity Access Token.
	CredentialAccessToken CredentialType = "access_token"
)

// Target is the resource an event is about: an ID when the target has one and
// the name at the time. Both are snapshot values, not references.
type Target struct {
	ID   string
	Name string
}

// Snapshot holds the self-contained fields shared by every Audit Event. It is
// embedded in each catalog event struct.
type Snapshot struct {
	Outcome     Outcome
	Scope       Scope
	Actor       Actor
	Target      Target
	RequestID   string
	ClientIP    string
	UserAgent   string
	Credential  CredentialType
	Environment string
	FolderPath  string
}

// Options configures a Service. Zero values use the defaults: a discarding
// logger, keep-forever retention and the system clock. Only the clock is meant
// to be faked in tests.
type Options struct {
	// Logger receives write failures that cannot fail the caller (failure
	// events) and timer errors. Nil discards them.
	Logger *slog.Logger
	// RetentionDays is SCYTALE_AUDIT_RETENTION_DAYS: 0 keeps Audit Events
	// forever; otherwise it is at least 30 (the caller passes validated config).
	RetentionDays int
	// Now returns the current time. Nil uses time.Now.
	Now func() time.Time
	// Maintenance runs from the in-process timer tick after partition
	// maintenance, so the server keeps one timer for all periodic cleanup
	// (for example deleting expired User Sessions). A failure is logged by
	// the timer and returned by Tick; it never stops partition maintenance.
	Maintenance func(context.Context) error
}

// Service is the public interface of the audit module.
type Service struct {
	pool          *pgxpool.Pool
	logger        *slog.Logger
	now           func() time.Time
	retentionDays int
	maintenance   func(context.Context) error

	mu      sync.Mutex
	pending map[collapseKey]*pendingFailure

	timerMu sync.Mutex
	started bool
	cancel  func()
	done    chan struct{}
}

// New returns a Service backed by pool.
func New(pool *pgxpool.Pool, opts Options) *Service {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	return &Service{
		pool:          pool,
		logger:        logger,
		now:           now,
		retentionDays: opts.RetentionDays,
		maintenance:   opts.Maintenance,
		pending:       make(map[collapseKey]*pendingFailure),
	}
}

// ErrInvalidEvent reports an event value that does not match its catalog
// definition. It is a caller programming error, not a runtime failure. Error
// text names the rule and field, never the submitted value.
var ErrInvalidEvent = errors.New("invalid audit event")
