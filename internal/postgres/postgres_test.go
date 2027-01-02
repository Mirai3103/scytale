package postgres_test

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/postgres/migrations"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestMigrateBringsEmptyDatabaseToCurrentSchema(t *testing.T) {
	ctx := context.Background()
	databaseURL := testdb.EmptyURL(t)
	pool, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)

	current, err := postgres.SchemaCurrent(ctx, pool)
	if err != nil {
		t.Fatalf("SchemaCurrent() on empty database error = %v", err)
	}
	if current {
		t.Fatal("SchemaCurrent() on empty database = true, want false")
	}

	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}

	current, err = postgres.SchemaCurrent(ctx, pool)
	if err != nil {
		t.Fatalf("SchemaCurrent() after migration error = %v", err)
	}
	if !current {
		t.Fatal("SchemaCurrent() after migration = false, want true")
	}

	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("second Migrate() error = %v, want idempotent", err)
	}
}

func TestMigrateAcceptsPoolOnlyOptionsInDatabaseURL(t *testing.T) {
	ctx := context.Background()
	databaseURL := testdb.EmptyURL(t)
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	databaseURL += separator + "pool_max_conns=3"

	pool, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate() with pool-only option error = %v", err)
	}
	current, err := postgres.SchemaCurrent(ctx, pool)
	if err != nil {
		t.Fatalf("SchemaCurrent() error = %v", err)
	}
	if !current {
		t.Fatal("SchemaCurrent() = false after migration, want true")
	}
}

func TestEmptyDatabaseIsNotCurrent(t *testing.T) {
	ctx := context.Background()
	pool := testdb.OpenEmpty(t)
	current, err := postgres.SchemaCurrent(ctx, pool)
	if err != nil {
		t.Fatalf("SchemaCurrent() error = %v", err)
	}
	if current {
		t.Fatal("SchemaCurrent() = true on empty database, want false")
	}
}

func openTestPool(t *testing.T, databaseURL string) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	pool, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("ping database: %v", err)
	}
	return pool
}

func mustRelease(t *testing.T, raw string) postgres.Release {
	t.Helper()
	release, err := postgres.ParseRelease(raw)
	if err != nil {
		t.Fatalf("ParseRelease(%q): %v", raw, err)
	}
	return release
}

func TestInspectSchemaReportsStates(t *testing.T) {
	ctx := context.Background()
	pool := openTestPool(t, testdb.EmptyURL(t))
	dev := postgres.DevelopmentRelease()

	info, err := postgres.InspectSchema(ctx, pool, dev)
	if err != nil {
		t.Fatalf("InspectSchema() on empty database error = %v", err)
	}
	if info.State != postgres.SchemaStateBehind || info.AppliedVersion != 0 || info.LatestVersion == 0 {
		t.Fatalf("empty database info = %+v, want behind at applied 0", info)
	}

	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	info, err = postgres.InspectSchema(ctx, pool, dev)
	if err != nil {
		t.Fatalf("InspectSchema() error = %v", err)
	}
	if info.State != postgres.SchemaStateCurrent || info.AppliedVersion != info.LatestVersion {
		t.Fatalf("migrated database info = %+v, want current at latest", info)
	}
	if info.RequiredRelease != "0.1.0" {
		t.Errorf("RequiredRelease = %q, want 0.1.0", info.RequiredRelease)
	}

	info, err = postgres.InspectSchema(ctx, pool, mustRelease(t, "0.1.0"))
	if err != nil || info.State != postgres.SchemaStateCurrent {
		t.Fatalf("InspectSchema(0.1.0) = %+v, %v; want current", info, err)
	}
	info, err = postgres.InspectSchema(ctx, pool, mustRelease(t, "0.0.9"))
	if err != nil {
		t.Fatalf("InspectSchema(0.0.9) error = %v", err)
	}
	if info.State != postgres.SchemaStateNeedsNewerRelease || info.RequiredRelease != "0.1.0" {
		t.Fatalf("InspectSchema(0.0.9) = %+v, want needs newer release 0.1.0", info)
	}

	if _, err := pool.Exec(ctx, `UPDATE schema_release SET minimum_release = '99.0.0'`); err != nil {
		t.Fatalf("raise minimum release: %v", err)
	}
	info, err = postgres.InspectSchema(ctx, pool, mustRelease(t, "98.0.0"))
	if err != nil {
		t.Fatalf("InspectSchema(98.0.0) error = %v", err)
	}
	if info.State != postgres.SchemaStateNeedsNewerRelease || info.RequiredRelease != "99.0.0" {
		t.Fatalf("InspectSchema(98.0.0) = %+v, want needs newer release 99.0.0", info)
	}
	info, err = postgres.InspectSchema(ctx, pool, dev)
	if err != nil || info.State != postgres.SchemaStateCurrent {
		t.Fatalf("dev InspectSchema() = %+v, %v; want current as newest release", info, err)
	}

	latest := info.LatestVersion
	if _, err := pool.Exec(ctx, `INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, true)`, latest+1); err != nil {
		t.Fatalf("record newer schema version: %v", err)
	}
	info, err = postgres.InspectSchema(ctx, pool, dev)
	if err != nil {
		t.Fatalf("InspectSchema() on newer schema error = %v", err)
	}
	if info.State != postgres.SchemaStateAhead || info.AppliedVersion != latest+1 {
		t.Fatalf("newer schema info = %+v, want ahead at %d", info, latest+1)
	}
	current, err := postgres.SchemaCurrent(ctx, pool)
	if err != nil || current {
		t.Errorf("SchemaCurrent() on newer schema = %v, %v; want false, nil", current, err)
	}
}

func TestMigrateRefusesSchemaNewerThanEmbedded(t *testing.T) {
	ctx := context.Background()
	pool := openTestPool(t, testdb.URL(t))
	latest := appliedVersionForTest(t, pool)
	if _, err := pool.Exec(ctx, `INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, true)`, latest+1); err != nil {
		t.Fatalf("record newer schema version: %v", err)
	}
	err := postgres.Migrate(ctx, pool)
	if err == nil {
		t.Fatal("Migrate() on a newer schema error = nil, want refusal")
	}
	if !strings.Contains(err.Error(), "newer than") {
		t.Errorf("Migrate() error = %q, want it to say the schema is newer", err)
	}
}

func TestMigrateFailsWhenReleaseRecordMissing(t *testing.T) {
	ctx := context.Background()
	pool := openTestPool(t, testdb.URL(t))
	if _, err := pool.Exec(ctx, `DELETE FROM schema_release WHERE version = 2`); err != nil {
		t.Fatalf("delete release record: %v", err)
	}
	err := postgres.Migrate(ctx, pool)
	if err == nil || !strings.Contains(err.Error(), "does not record") {
		t.Errorf("Migrate() error = %v, want missing release record error", err)
	}
	_, err = postgres.InspectSchema(ctx, pool, postgres.DevelopmentRelease())
	if err == nil || !strings.Contains(err.Error(), "does not record") {
		t.Errorf("InspectSchema() error = %v, want missing release record error", err)
	}
}

func appliedVersionForTest(t *testing.T, pool *pgxpool.Pool) int64 {
	t.Helper()
	var version int64
	if err := pool.QueryRow(context.Background(), `SELECT COALESCE(MAX(version_id), 0) FROM goose_db_version WHERE is_applied`).Scan(&version); err != nil {
		t.Fatalf("read applied version: %v", err)
	}
	return version
}

func databaseBeforeSchemaReleaseForTest(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	databaseURL := testdb.EmptyURL(t)
	pool := openTestPool(t, databaseURL)
	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	for _, table := range []string{"schema_release", "deks", "audit_log", "organization_membership_roles", "organization_memberships", "organization_roles", "organizations", "user_sessions", "users"} {
		if _, err := pool.Exec(ctx, `DROP TABLE `+table); err != nil {
			t.Fatalf("drop %s: %v", table, err)
		}
	}
	if _, err := pool.Exec(ctx, `DELETE FROM goose_db_version WHERE version_id >= 3`); err != nil {
		t.Fatalf("remove migration 3 and later records: %v", err)
	}
	return databaseURL
}

func TestMigrateSerializesReplicasWithSessionAdvisoryLock(t *testing.T) {
	ctx := context.Background()
	databaseURL := databaseBeforeSchemaReleaseForTest(t)
	pool := openTestPool(t, databaseURL)
	locker := openTestPool(t, databaseURL)

	conn, err := locker.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock connection: %v", err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		conn.Release()
		t.Fatalf("begin lock transaction: %v", err)
	}
	if _, err := tx.Exec(ctx, `LOCK TABLE goose_db_version IN ACCESS EXCLUSIVE MODE`); err != nil {
		_ = tx.Rollback(ctx)
		conn.Release()
		t.Fatalf("lock goose_db_version: %v", err)
	}

	results := make(chan error, 2)
	for range 2 {
		go func() {
			results <- postgres.Migrate(ctx, pool)
		}()
	}
	waitForAdvisoryLockCountsForTest(t, locker, 1, 1)

	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("release table lock: %v", err)
	}
	conn.Release()
	for range 2 {
		if err := <-results; err != nil {
			t.Errorf("concurrent Migrate() error = %v", err)
		}
	}
	current, err := postgres.SchemaCurrent(ctx, pool)
	if err != nil || !current {
		t.Fatalf("SchemaCurrent() = %v, %v; want true, nil after concurrent migrations", current, err)
	}
}

func waitForAdvisoryLockCountsForTest(t *testing.T, pool *pgxpool.Pool, granted, waiting int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var gotGranted, gotWaiting int64
	for time.Now().Before(deadline) {
		err := pool.QueryRow(context.Background(), `
			SELECT count(*) FILTER (WHERE granted), count(*) FILTER (WHERE NOT granted)
			FROM pg_locks
			WHERE locktype = 'advisory'
			  AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&gotGranted, &gotWaiting)
		if err == nil && int(gotGranted) == granted && int(gotWaiting) == waiting {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("advisory locks granted=%d waiting=%d, want granted=%d waiting=%d", gotGranted, gotWaiting, granted, waiting)
}

func TestInspectSchemaCompatibleAhead(t *testing.T) {
	ctx := context.Background()
	pool := openTestPool(t, testdb.URL(t))
	latest := appliedVersionForTest(t, pool)
	future := latest + 1
	if _, err := pool.Exec(ctx, `INSERT INTO goose_db_version (version_id, is_applied) VALUES ($1, true)`, future); err != nil {
		t.Fatalf("record newer schema version: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO schema_release (version, migration, minimum_release) VALUES ($1, '00004_future', '1.0.0')`, future); err != nil {
		t.Fatalf("record newer release floor: %v", err)
	}

	info, err := postgres.InspectSchema(ctx, pool, mustRelease(t, "1.0.0"))
	if err != nil {
		t.Fatalf("InspectSchema(1.0.0) error = %v", err)
	}
	if info.State != postgres.SchemaStateCompatibleAhead || info.AppliedVersion != future || info.LatestVersion != latest {
		t.Fatalf("InspectSchema(1.0.0) = %+v, want compatible ahead at %d (latest %d)", info, future, latest)
	}
	if info.RequiredRelease != "1.0.0" {
		t.Errorf("RequiredRelease = %q, want 1.0.0", info.RequiredRelease)
	}

	info, err = postgres.InspectSchema(ctx, pool, mustRelease(t, "0.9.9"))
	if err != nil {
		t.Fatalf("InspectSchema(0.9.9) error = %v", err)
	}
	if info.State != postgres.SchemaStateNeedsNewerRelease || info.RequiredRelease != "1.0.0" {
		t.Fatalf("InspectSchema(0.9.9) = %+v, want needs newer release 1.0.0", info)
	}

	info, err = postgres.InspectSchema(ctx, pool, postgres.DevelopmentRelease())
	if err != nil {
		t.Fatalf("InspectSchema(dev) error = %v", err)
	}
	if info.State != postgres.SchemaStateAhead {
		t.Fatalf("InspectSchema(dev) = %+v, want ahead for a schema with unembedded migrations", info)
	}

	if _, err := pool.Exec(ctx, `DELETE FROM schema_release WHERE version = $1`, future); err != nil {
		t.Fatalf("remove future release row: %v", err)
	}
	info, err = postgres.InspectSchema(ctx, pool, mustRelease(t, "2.0.0"))
	if err != nil {
		t.Fatalf("InspectSchema with untracked migration error = %v", err)
	}
	if info.State != postgres.SchemaStateAhead {
		t.Fatalf("InspectSchema with untracked migration = %+v, want ahead", info)
	}

	if _, err := pool.Exec(ctx, `DROP TABLE schema_release`); err != nil {
		t.Fatalf("drop schema_release: %v", err)
	}
	if _, err := postgres.InspectSchema(ctx, pool, postgres.DevelopmentRelease()); err == nil || !strings.Contains(err.Error(), "schema_release table is missing") {
		t.Errorf("InspectSchema with dropped schema_release error = %v, want missing table error", err)
	}
}

func TestMigrateFailsOnInvalidMinimumRelease(t *testing.T) {
	ctx := context.Background()
	pool := openTestPool(t, testdb.URL(t))
	if _, err := pool.Exec(ctx, `ALTER TABLE schema_release DROP CONSTRAINT schema_release_minimum_release_check`); err != nil {
		t.Fatalf("drop minimum release check: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE schema_release SET minimum_release = '99999999999999999999.0.0' WHERE version = 3`); err != nil {
		t.Fatalf("set overflowing minimum release: %v", err)
	}
	err := postgres.Migrate(ctx, pool)
	if err == nil || !strings.Contains(err.Error(), "invalid minimum release") {
		t.Errorf("Migrate() error = %v, want invalid minimum release error", err)
	}
}

func TestMigrateReleasesAdvisoryLockAfterFailure(t *testing.T) {
	ctx := context.Background()
	pool := openTestPool(t, testdb.EmptyURL(t))
	if _, err := pool.Exec(ctx, `CREATE TABLE instance (id integer)`); err != nil {
		t.Fatalf("create conflicting table: %v", err)
	}
	if err := postgres.Migrate(ctx, pool); err == nil {
		t.Fatal("Migrate() error = nil with conflicting instance table, want failure")
	}
	waitForAdvisoryLockCountsForTest(t, pool, 0, 0)
}

func TestMigrateFailsWhenUnlockReportsLockNotHeld(t *testing.T) {
	ctx := context.Background()
	pool := openTestPool(t, testdb.EmptyURL(t))
	statements := []string{
		`CREATE FUNCTION release_migration_lock() RETURNS event_trigger LANGUAGE plpgsql AS $$
		 BEGIN
		   PERFORM pg_advisory_unlock_all();
		 END $$`,
		`CREATE EVENT TRIGGER release_migration_lock ON ddl_command_end
		 WHEN TAG IN ('CREATE TABLE') EXECUTE FUNCTION release_migration_lock()`,
	}
	for _, statement := range statements {
		if _, err := pool.Exec(ctx, statement); err != nil {
			t.Fatalf("install lock-release trigger: %v", err)
		}
	}
	err := postgres.Migrate(ctx, pool)
	if err == nil || !strings.Contains(err.Error(), "migration lock was not held") {
		t.Errorf("Migrate() error = %v, want error that the migration lock was not held", err)
	}
}

func TestMigrateWithHookRunsAfterMigrationsUnderLockAndFailsRun(t *testing.T) {
	ctx := context.Background()
	pool := openTestPool(t, testdb.EmptyURL(t))
	called := false
	err := postgres.MigrateWithHook(ctx, pool, func(ctx context.Context, tx pgx.Tx) error {
		called = true
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass('audit_log') IS NOT NULL`).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return errors.New("audit_log is missing when the hook runs")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("MigrateWithHook() error = %v", err)
	}
	if !called {
		t.Fatal("MigrateWithHook() did not call the hook")
	}
	current, err := postgres.SchemaCurrent(ctx, pool)
	if err != nil || !current {
		t.Fatalf("SchemaCurrent() = %v, %v; want true, nil", current, err)
	}

	failingPool := openTestPool(t, testdb.EmptyURL(t))
	hookErr := errors.New("hook failed")
	err = postgres.MigrateWithHook(ctx, failingPool, func(context.Context, pgx.Tx) error {
		return hookErr
	})
	if !errors.Is(err, hookErr) {
		t.Fatalf("MigrateWithHook() with failing hook error = %v, want hook failure", err)
	}
	waitForAdvisoryLockCountsForTest(t, failingPool, 0, 0)
	current, err = postgres.SchemaCurrent(ctx, failingPool)
	if err != nil || !current {
		t.Fatalf("SchemaCurrent() after failed hook = %v, %v; want true, nil (migrations stay applied)", current, err)
	}
}

func TestOrganizationMembershipsHasUserLookupIndex(t *testing.T) {
	ctx := context.Background()
	pool := openTestPool(t, testdb.EmptyURL(t))
	if err := postgres.Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	var indexdef string
	if err := pool.QueryRow(ctx, `
		SELECT indexdef
		FROM pg_indexes
		WHERE schemaname = 'public'
		  AND tablename = 'organization_memberships'
		  AND indexname = 'organization_memberships_user_id_idx'`).Scan(&indexdef); err != nil {
		t.Fatalf("read organization_memberships_user_id_idx: %v", err)
	}
	if !strings.Contains(indexdef, "(user_id, organization_id)") {
		t.Errorf("index definition = %q, want (user_id, organization_id)", indexdef)
	}
}

func TestEmbeddedMigrationsAreForwardOnly(t *testing.T) {
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatalf("list embedded migrations: %v", err)
	}
	if len(names) == 0 {
		t.Fatal("no embedded migrations")
	}
	for _, name := range names {
		data, err := fs.ReadFile(migrations.FS, name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		content := string(data)
		if !strings.Contains(content, "-- +goose Up") {
			t.Errorf("%s has no -- +goose Up section", name)
		}
		lower := strings.ToLower(content)
		if strings.Contains(lower, "+goose down") {
			t.Errorf("%s contains a down migration", name)
		}
		if strings.Contains(content, "NO TRANSACTION") {
			t.Errorf("%s opts out of a per-migration transaction", name)
		}
	}
}
