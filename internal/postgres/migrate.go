package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"sync"

	"github.com/Mirai3103/scytale/internal/postgres/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// MigrationLockKey is the fixed pg_advisory_lock key that serializes migration
// runs across replicas. Migrate holds it as a session lock on a dedicated
// connection that stays open for the whole run, so PgBouncer transaction mode
// — which cannot hold session advisory locks — is unsupported (ADR-0010).
const MigrationLockKey int64 = 0x736379746d696772 // "scyt migr"

// Migrate applies every embedded migration once, forward only. It holds the
// session advisory lock for the whole run, so replicas starting together wait
// for each other while staying live but not ready. Goose runs each migration
// in its own transaction (no migration opts out), and a failing migration
// rolls back only its own transaction and returns an error.
//
// It reuses the pool's resolved connection configuration so pool-only URL
// options do not break the migration connections.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	connConfig := pool.Config().ConnConfig
	if connConfig == nil {
		return errors.New("database pool has no connection configuration")
	}

	lockConn, err := pgx.ConnectConfig(ctx, connConfig)
	if err != nil {
		return fmt.Errorf("connect for migration lock: %w", err)
	}
	defer func() { _ = lockConn.Close(context.Background()) }()
	if _, err := lockConn.Exec(ctx, `SELECT pg_advisory_lock($1)`, MigrationLockKey); err != nil {
		return fmt.Errorf("acquire migration lock: %w", err)
	}

	latest, err := latestVersion()
	if err != nil {
		return err
	}
	applied, err := appliedVersion(ctx, lockConn)
	if err != nil {
		return err
	}
	if applied > latest {
		return fmt.Errorf("database schema version %d is newer than the newest embedded migration (%d)", applied, latest)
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
	if err := verifyReleaseRecords(ctx, db); err != nil {
		return err
	}
	return nil
}

// appliedVersion returns the newest applied goose migration version, or 0
// when the database has never been migrated.
func appliedVersion(ctx context.Context, q rowQuerier) (int64, error) {
	var version int64
	err := q.QueryRow(ctx, `SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied`).Scan(&version)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == undefinedTableCode {
			return 0, nil
		}
		return 0, fmt.Errorf("read schema version: %w", err)
	}
	return version, nil
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// embeddedMigration is one SQL migration file embedded in the binary.
type embeddedMigration struct {
	version int64
	name    string // file base name without the .sql suffix
}

var embeddedMigrationFiles = sync.OnceValues(func() ([]embeddedMigration, error) {
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		return nil, fmt.Errorf("list embedded migrations: %w", err)
	}
	if len(names) == 0 {
		return nil, errors.New("no embedded migrations")
	}
	files := make([]embeddedMigration, 0, len(names))
	for _, name := range names {
		base := path.Base(name)
		prefix, _, ok := strings.Cut(base, "_")
		if !ok {
			return nil, fmt.Errorf("invalid migration filename %q", base)
		}
		version, err := strconv.ParseInt(prefix, 10, 64)
		if err != nil || version <= 0 {
			return nil, fmt.Errorf("invalid migration filename %q", base)
		}
		files = append(files, embeddedMigration{version: version, name: strings.TrimSuffix(base, ".sql")})
	}
	return files, nil
})

func latestVersion() (int64, error) {
	files, err := embeddedMigrationFiles()
	if err != nil {
		return 0, err
	}
	var latest int64
	for _, file := range files {
		if file.version > latest {
			latest = file.version
		}
	}
	return latest, nil
}

// verifyReleaseRecords enforces that every embedded migration recorded the
// oldest release that can use the schema it produces. A migration that omits
// its schema_release row fails the migration run instead of shipping
// unguarded.
func verifyReleaseRecords(ctx context.Context, db *sql.DB) error {
	embedded, err := embeddedMigrationFiles()
	if err != nil {
		return err
	}
	rows, err := db.QueryContext(ctx, `SELECT version, migration FROM schema_release`)
	if err != nil {
		return fmt.Errorf("read schema release records: %w", err)
	}
	defer func() { _ = rows.Close() }()
	recorded := make(map[int64]string, len(embedded))
	for rows.Next() {
		var (
			version int64
			name    string
		)
		if err := rows.Scan(&version, &name); err != nil {
			return fmt.Errorf("read schema release records: %w", err)
		}
		recorded[version] = name
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read schema release records: %w", err)
	}
	for _, file := range embedded {
		name, ok := recorded[file.version]
		if !ok {
			return fmt.Errorf("migration %s does not record its minimum release in schema_release", file.name)
		}
		if name != file.name {
			return fmt.Errorf("schema_release version %d names migration %q, want %q", file.version, name, file.name)
		}
	}
	return nil
}
