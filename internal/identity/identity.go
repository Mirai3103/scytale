// Package identity owns Users, User Sessions and Instance bootstrap.
package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/identity/internal/db"
	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const undefinedTableCode = "42P01"

// ErrInstanceStateMissing reports that the stored Instance state cannot be read
// yet: the schema is not migrated or the singleton row is absent. Startup
// listens before migrating, so public reads can race the first migration.
var ErrInstanceStateMissing = errors.New("instance state is missing")

// Options configures a Service. Bootstrap requires both Audit (which writes
// the bootstrap Audit Events in the caller's transaction) and Tenancy (which
// creates the Organization, its built-in Roles and its Membership in the same
// transaction).
type Options struct {
	Audit   *audit.Service
	Tenancy *tenancy.Service
	// Now returns the current time for session expiry and activity. Nil uses
	// time.Now.
	Now func() time.Time
	// WebSessionIdleTTL and WebSessionMaxTTL bound a web User Session. Zero
	// uses the spec defaults (7 idle days and 30 days in total). The service
	// refreshes last_seen_at at most every 5 minutes and at most half the idle
	// TTL, clamps a sub-second max TTL to one second, and caps the cookie
	// Max-Age at math.MaxInt32 seconds.
	WebSessionIdleTTL time.Duration
	WebSessionMaxTTL  time.Duration
	// BootstrapToken is SCYTALE_BOOTSTRAP_TOKEN. An empty value means browser
	// setup cannot succeed while a token is required.
	BootstrapToken redact.Value
	// BootstrapTokenRequired reports whether browser setup requires the
	// bootstrap token: the public URL is not a loopback address.
	BootstrapTokenRequired bool
}

// Service is the public interface of the identity module.
type Service struct {
	pool                     *pgxpool.Pool
	queries                  *db.Queries
	audit                    *audit.Service
	tenancy                  *tenancy.Service
	now                      func() time.Time
	webSessionIdleTTL        time.Duration
	webSessionMaxTTL         time.Duration
	bootstrapTokenHash       [sha256.Size]byte
	bootstrapTokenConfigured bool
	bootstrapTokenRequired   bool
}

// New returns a Service backed by pool.
func New(pool *pgxpool.Pool, opts Options) *Service {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	idleTTL := opts.WebSessionIdleTTL
	if idleTTL <= 0 {
		idleTTL = defaultWebSessionIdleTTL
	}
	maxTTL := opts.WebSessionMaxTTL
	if maxTTL <= 0 {
		maxTTL = defaultWebSessionMaxTTL
	}
	if maxTTL < time.Second {
		maxTTL = time.Second
	}
	token := opts.BootstrapToken.Reveal()
	return &Service{
		pool:                     pool,
		queries:                  db.New(pool),
		audit:                    opts.Audit,
		tenancy:                  opts.Tenancy,
		now:                      now,
		webSessionIdleTTL:        idleTTL,
		webSessionMaxTTL:         maxTTL,
		bootstrapTokenHash:       sha256.Sum256([]byte(token)),
		bootstrapTokenConfigured: token != "",
		bootstrapTokenRequired:   opts.BootstrapTokenRequired,
	}
}

// Initialized reports whether the Instance has been claimed. It returns
// ErrInstanceStateMissing while no Instance state row exists.
func (s *Service) Initialized(ctx context.Context) (bool, error) {
	initialized, err := s.queries.InstanceInitialized(ctx)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) || isUndefinedTable(err) {
			return false, ErrInstanceStateMissing
		}
		return false, fmt.Errorf("read Instance state: %w", err)
	}
	return initialized, nil
}

func isUndefinedTable(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == undefinedTableCode
}
