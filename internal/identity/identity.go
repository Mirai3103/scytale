// Package identity owns Users, User Sessions and Instance bootstrap.
package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/identity/internal/db"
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

// Options configures a Service. Audit is required for Bootstrap; it writes the
// bootstrap Audit Events through the audit module in the caller's transaction.
type Options struct {
	Audit *audit.Service
}

// Service is the public interface of the identity module.
type Service struct {
	pool    *pgxpool.Pool
	queries *db.Queries
	audit   *audit.Service
	tenancy *tenancy.Service
}

// New returns a Service backed by pool.
func New(pool *pgxpool.Pool, opts Options) *Service {
	return &Service{
		pool:    pool,
		queries: db.New(pool),
		audit:   opts.Audit,
		tenancy: tenancy.New(pool, tenancy.Options{Audit: opts.Audit}),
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
