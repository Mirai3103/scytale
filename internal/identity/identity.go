// Package identity owns Users, User Sessions and Instance bootstrap.
package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/Mirai3103/scytale/internal/identity/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const undefinedTableCode = "42P01"

// ErrInstanceStateMissing reports that the stored Instance state cannot be read
// yet: the schema is not migrated or the singleton row is absent. Startup
// listens before migrating, so public reads can race the first migration.
var ErrInstanceStateMissing = errors.New("instance state is missing")

// Service is the public interface of the identity module.
type Service struct {
	queries *db.Queries
}

// New returns a Service backed by pool.
func New(pool *pgxpool.Pool) *Service {
	return &Service{queries: db.New(pool)}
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
