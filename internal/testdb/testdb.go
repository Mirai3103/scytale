// Package testdb provisions isolated PostgreSQL databases for tests.
//
// SCYTALE_TEST_DATABASE_URL is required. Migrations run once into a shared
// template database and every test gets its own copy.
package testdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/config"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/postgres/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	templatePrefix   = "scytale_template_"
	advisoryLockKey  = int64(0x5c17a1e)
	operationTimeout = 60 * time.Second
)

var (
	ensureOnce sync.Once
	ensureErr  error
)

func baseURL() (string, error) {
	raw := strings.TrimSpace(config.TestDatabaseURL())
	if raw == "" {
		return "", errors.New("SCYTALE_TEST_DATABASE_URL is required for database tests")
	}
	return raw, nil
}

func requiredBaseURL(t *testing.T) string {
	t.Helper()
	raw, err := baseURL()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func templateDatabaseName() (string, error) {
	hash, err := migrations.Hash()
	if err != nil {
		return "", err
	}
	return templatePrefix + hash, nil
}

// URL creates a fresh copy of the migrated template database for one test.
func URL(t *testing.T) string {
	t.Helper()
	ensureTemplate(t)
	return createDatabase(t, true)
}

// EmptyURL creates a fresh database with no schema for one test.
func EmptyURL(t *testing.T) string {
	t.Helper()
	ensureTemplate(t)
	return createDatabase(t, false)
}

// OpenEmpty returns a pooled connection to a fresh empty database.
func OpenEmpty(t *testing.T) *pgxpool.Pool {
	t.Helper()
	return openPool(t, EmptyURL(t))
}

func openPool(t *testing.T, databaseURL string) *pgxpool.Pool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), operationTimeout)
	defer cancel()
	pool, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open test pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatalf("ping test database: %v", err)
	}
	return pool
}

func ensureTemplate(t *testing.T) {
	t.Helper()
	base := requiredBaseURL(t)
	templateName, err := templateDatabaseName()
	if err != nil {
		t.Fatalf("compute test template name: %v", err)
	}
	if dbName(base) == templateName {
		t.Fatal("SCYTALE_TEST_DATABASE_URL must not point at the template database")
	}
	ensureOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), operationTimeout)
		defer cancel()
		ensureErr = createOrRefreshTemplate(ctx, base, templateName)
	})
	if ensureErr != nil {
		t.Fatalf("prepare test template database: %v", ensureErr)
	}
}

func createOrRefreshTemplate(ctx context.Context, base, templateName string) error {
	return withLockedConn(ctx, base, func(conn *pgx.Conn) error {
		exists, err := databaseExists(ctx, conn, templateName)
		if err != nil {
			return err
		}
		templateURL, err := replaceDatabase(base, templateName)
		if err != nil {
			return err
		}
		if exists {
			current, err := schemaCurrent(ctx, templateURL)
			if err == nil && current {
				return nil
			}
		}
		if _, err := conn.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`, templateName); err != nil {
			return fmt.Errorf("terminate template connections: %w", err)
		}
		if _, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+quoteIdent(templateName)); err != nil {
			return fmt.Errorf("drop stale template database: %w", err)
		}
		if _, err := conn.Exec(ctx, "CREATE DATABASE "+quoteIdent(templateName)); err != nil {
			return fmt.Errorf("create template database: %w", err)
		}
		migratePool, err := postgres.Open(ctx, templateURL)
		if err != nil {
			return fmt.Errorf("open template database for migration: %w", err)
		}
		defer migratePool.Close()
		if err := postgres.Migrate(ctx, migratePool); err != nil {
			return fmt.Errorf("migrate template database: %w", err)
		}
		return nil
	})
}

func schemaCurrent(ctx context.Context, databaseURL string) (bool, error) {
	pool, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		return false, err
	}
	defer pool.Close()
	return postgres.SchemaCurrent(ctx, pool)
}

func createDatabase(t *testing.T, fromTemplate bool) string {
	t.Helper()
	base := requiredBaseURL(t)
	name, err := randomName()
	if err != nil {
		t.Fatalf("generate test database name: %v", err)
	}
	templateName := ""
	if fromTemplate {
		templateName, err = templateDatabaseName()
		if err != nil {
			t.Fatalf("compute test template name: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), operationTimeout)
	defer cancel()
	err = withLockedConn(ctx, base, func(conn *pgx.Conn) error {
		statement := "CREATE DATABASE " + quoteIdent(name)
		if fromTemplate {
			statement += " TEMPLATE " + quoteIdent(templateName)
		}
		_, err := conn.Exec(ctx, statement)
		return err
	})
	if err != nil {
		t.Fatalf("create test database: %v", err)
	}
	databaseURL, err := replaceDatabase(base, name)
	if err != nil {
		t.Fatalf("build test database URL: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), operationTimeout)
		defer cancel()
		if err := withLockedConn(ctx, base, func(conn *pgx.Conn) error {
			_, err := conn.Exec(ctx, "DROP DATABASE IF EXISTS "+quoteIdent(name)+" WITH (FORCE)")
			return err
		}); err != nil {
			t.Errorf("drop test database %s: %v", name, err)
		}
	})
	return databaseURL
}

func withLockedConn(ctx context.Context, databaseURL string, fn func(*pgx.Conn) error) error {
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		return fmt.Errorf("connect to PostgreSQL: %w", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, advisoryLockKey); err != nil {
		return fmt.Errorf("acquire test database lock: %w", err)
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, advisoryLockKey)
	}()
	return fn(conn)
}

func databaseExists(ctx context.Context, conn *pgx.Conn, name string) (bool, error) {
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)`, name).Scan(&exists); err != nil {
		return false, fmt.Errorf("check template database: %w", err)
	}
	return exists, nil
}

func replaceDatabase(raw, name string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("invalid SCYTALE_TEST_DATABASE_URL")
	}
	u.Path = "/" + name
	return u.String(), nil
}

func dbName(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(u.Path, "/")
}

func randomName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "scytale_test_" + hex.EncodeToString(b[:]), nil
}

func quoteIdent(name string) string {
	return pgx.Identifier{name}.Sanitize()
}
