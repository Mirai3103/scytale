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
	"time"

	"github.com/Mirai3103/scytale/internal/postgres/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// migrationLockKey is the fixed pg_advisory_lock key that serializes migration
// runs across replicas. Migrate holds it as a session lock on the same single
// connection that runs goose, so the lock-holding session cannot go idle while
// migrations are running. PgBouncer transaction mode — which cannot hold
// session advisory locks — is unsupported (ADR-0010).
const migrationLockKey int64 = 0x736379746d696772 // "scyt migr"

// migrationUnlockTimeout bounds the explicit unlock after goose finishes.
const migrationUnlockTimeout = 5 * time.Second

// MigrateHook runs inside one transaction after every embedded migration is
// applied and verified, while the migration session lock is still held. It is
// how a post-migration step that needs a pgx transaction (for example
// transferring Audit Log ownership to the server role) runs without exposing
// the session lock to another replica.
type MigrateHook func(ctx context.Context, tx pgx.Tx) error

// Migrate applies every embedded migration once, forward only. It holds the
// session advisory lock for the whole run, so replicas starting together wait
// for each other while staying live but not ready. Goose runs each migration
// in its own transaction (no migration opts out), and a failing migration
// rolls back only its own transaction and returns an error.
//
// The lock and goose share one session: the stdlib pool allows at most one
// connection, and the lock is taken on it before goose runs. After goose
// finishes, Migrate explicitly unlocks with a bounded context and fails if the
// lock is no longer held.
//
// It reuses the pool's resolved connection configuration so pool-only URL
// options do not break the migration connection.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	return MigrateWithHook(ctx, pool, nil)
}

// runMigrateHook runs hook in one transaction on a separate pgx connection
// while the caller still holds the migration session lock. It dials its own
// connection because goose's database/sql handle yields *sql.Tx, while the
// hook runs in a pgx.Tx; the migration lock stays held on the goose session.
func runMigrateHook(ctx context.Context, connConfig *pgx.ConnConfig, hook MigrateHook) error {
	conn, err := pgx.ConnectConfig(ctx, connConfig)
	if err != nil {
		return fmt.Errorf("connect for post-migration step: %w", err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin post-migration step: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := hook(ctx, tx); err != nil {
		return fmt.Errorf("post-migration step: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit post-migration step: %w", err)
	}
	return nil
}

// MigrateWithHook is Migrate with a hook that runs in its own transaction
// after every migration and schema release record are verified, before the
// migration lock is released. A failing hook fails the run; other replicas
// waiting for the lock never observe a half-applied post-migration step.
func MigrateWithHook(ctx context.Context, pool *pgxpool.Pool, hook MigrateHook) error {
	connConfig := pool.Config().ConnConfig
	if connConfig == nil {
		return errors.New("database pool has no connection configuration")
	}

	db := stdlib.OpenDB(*connConfig)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer func() { _ = db.Close() }()

	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("connect for migration: %w", err)
	}
	if _, err := db.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, migrationLockKey); err != nil {
		return fmt.Errorf("acquire migration lock: %w", err)
	}

	latest, err := latestVersion()
	if err != nil {
		return err
	}
	applied, err := appliedVersion(ctx, pool)
	if err != nil {
		return err
	}
	if applied > latest {
		return fmt.Errorf("database schema version %d is newer than the newest embedded migration (%d)", applied, latest)
	}

	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	if err != nil {
		return fmt.Errorf("prepare migrations: %w", err)
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}

	applied, err = appliedVersion(ctx, pool)
	if err != nil {
		return err
	}
	records, tracked, err := schemaReleaseRecords(ctx, pool, applied)
	if err != nil {
		return err
	}
	if !tracked {
		return errors.New("schema release records are missing after migration")
	}
	if err := verifyTrackedRecords(records, applied); err != nil {
		return err
	}
	if hook != nil {
		if err := runMigrateHook(ctx, connConfig, hook); err != nil {
			return err
		}
	}

	unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), migrationUnlockTimeout)
	defer cancel()
	var unlocked bool
	if err := db.QueryRowContext(unlockCtx, `SELECT pg_advisory_unlock($1)`, migrationLockKey).Scan(&unlocked); err != nil {
		return fmt.Errorf("release migration lock: %w", err)
	}
	if !unlocked {
		return errors.New("migration lock was not held at the end of the run")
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
