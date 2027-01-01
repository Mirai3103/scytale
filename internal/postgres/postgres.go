// Package postgres owns the connection pool, migrations and schema readiness.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"sync"

	"github.com/Mirai3103/scytale/internal/postgres/migrations"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

const undefinedTableCode = "42P01"

// Open creates a connection pool. It does not require the database to be
// reachable until the first query or Ping.
func Open(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, errors.New("invalid PostgreSQL connection configuration")
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("create PostgreSQL pool: %w", err)
	}
	return pool, nil
}

// Migrate applies every embedded migration once, forward only. It reuses the
// pool's resolved connection configuration so pool-only URL options do not
// break the migration connection.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	connConfig := pool.Config().ConnConfig
	if connConfig == nil {
		return errors.New("database pool has no connection configuration")
	}
	db := stdlib.OpenDB(*connConfig)
	defer func() { _ = db.Close() }()

	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("connect for migration: %w", err)
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	if err != nil {
		return fmt.Errorf("prepare migrations: %w", err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	return nil
}

// SchemaCurrent reports whether the database has exactly the newest embedded
// migration applied.
func SchemaCurrent(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	latest, err := latestVersion()
	if err != nil {
		return false, err
	}
	var version int64
	err = pool.QueryRow(ctx, `SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied`).Scan(&version)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == undefinedTableCode {
			return false, nil
		}
		return false, fmt.Errorf("read schema version: %w", err)
	}
	return version == latest, nil
}

var latestVersion = sync.OnceValues(func() (int64, error) {
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		return 0, fmt.Errorf("list embedded migrations: %w", err)
	}
	if len(names) == 0 {
		return 0, errors.New("no embedded migrations")
	}
	var maxVersion int64
	for _, name := range names {
		prefix, _, ok := strings.Cut(path.Base(name), "_")
		if !ok {
			return 0, fmt.Errorf("invalid migration filename %q", name)
		}
		version, err := strconv.ParseInt(prefix, 10, 64)
		if err != nil || version <= 0 {
			return 0, fmt.Errorf("invalid migration filename %q", name)
		}
		if version > maxVersion {
			maxVersion = version
		}
	}
	return maxVersion, nil
})
