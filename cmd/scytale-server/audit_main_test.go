package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/config"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/Mirai3103/scytale/internal/testleak"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func expectedAuditPartitions(now time.Time) []string {
	utc := now.UTC()
	first := time.Date(utc.Year(), utc.Month(), 1, 0, 0, 0, 0, time.UTC)
	names := make([]string, 0, 3)
	for i := range 3 {
		month := first.AddDate(0, i, 0)
		names = append(names, fmt.Sprintf("audit_log_%04d_%02d", month.Year(), int(month.Month())))
	}
	slices.Sort(names)
	return names
}

func auditPartitions(t *testing.T, pool *pgxpool.Pool) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(), `
		SELECT c.relname
		FROM pg_inherits i
		JOIN pg_class c ON c.oid = i.inhrelid
		WHERE i.inhparent = to_regclass('audit_log')
		ORDER BY c.relname`)
	if err != nil {
		t.Fatalf("list audit partitions: %v", err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan audit partition: %v", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("list audit partitions: %v", err)
	}
	slices.Sort(names)
	return names
}

func testTableOwner(t *testing.T, pool *pgxpool.Pool, table string) string {
	t.Helper()
	var owner string
	if err := pool.QueryRow(context.Background(), `
		SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = to_regclass($1)`, table).Scan(&owner); err != nil {
		t.Fatalf("read owner of %s: %v", table, err)
	}
	return owner
}

// createBinaryTestRole creates a cluster-wide login role through the admin
// connection named by SCYTALE_TEST_DATABASE_URL. Register it before calling
// testdb.URL/EmptyURL so the role is dropped after the test database is gone.
func createBinaryTestRole(t *testing.T, prefix string, superuser bool) (string, string) {
	t.Helper()
	adminURL := strings.TrimSpace(config.TestDatabaseURL())
	if adminURL == "" {
		t.Fatal("SCYTALE_TEST_DATABASE_URL is required for role tests")
	}
	adminPool, err := postgres.Open(context.Background(), adminURL)
	if err != nil {
		t.Fatalf("open admin pool: %v", err)
	}
	t.Cleanup(adminPool.Close)
	if err := adminPool.Ping(context.Background()); err != nil {
		t.Fatalf("ping admin database: %v", err)
	}
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	name := prefix + "_" + suffix
	password := "pw_" + suffix
	statement := "CREATE ROLE " + pgx.Identifier{name}.Sanitize() + " LOGIN PASSWORD '" + password + "'"
	if superuser {
		statement += " SUPERUSER"
	}
	if _, err := adminPool.Exec(context.Background(), statement); err != nil {
		t.Fatalf("create test role %s: %v", name, err)
	}
	t.Cleanup(func() {
		if _, err := adminPool.Exec(context.Background(), "DROP ROLE IF EXISTS "+pgx.Identifier{name}.Sanitize()); err != nil {
			t.Errorf("drop test role %s: %v", name, err)
		}
	})
	return name, password
}

func roleDatabaseURL(t *testing.T, databaseURL, role, password string) string {
	t.Helper()
	u, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatalf("parse test database URL: %v", err)
	}
	u.User = url.UserPassword(role, password)
	return u.String()
}

func TestBinaryStartupLogsAuditRetentionAndCreatesPartitions(t *testing.T) {
	bin := buildServer(t)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)

	tests := []struct {
		name             string
		retentionSetting string
		wantRetention    int
	}{
		{"default retention", "", 365},
		{"configured retention", "SCYTALE_AUDIT_RETENTION_DAYS=90", 90},
		{"keep forever retention", "SCYTALE_AUDIT_RETENTION_DAYS=0", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			databaseURL := testdb.URL(t)
			env := []string{
				"SCYTALE_DATABASE_URL=" + databaseURL,
				"SCYTALE_ROOT_KEY=" + testRootKeyHex,
				"SCYTALE_PUBLIC_URL=https://scytale.example.com",
				"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
			}
			if tc.retentionSetting != "" {
				env = append(env, tc.retentionSetting)
			}
			srv := launchServerWithEnv(t, bin, cleanEnv(env...))
			defer srv.stop()
			starting := srv.waitLog(t, "server starting", 15*time.Second)
			if starting.AuditRetentionDays == nil {
				t.Fatalf("server starting log has no audit_retention_days field: %+v", starting)
			}
			if *starting.AuditRetentionDays != tc.wantRetention {
				t.Errorf("server starting audit_retention_days = %d, want %d", *starting.AuditRetentionDays, tc.wantRetention)
			}
			srv.waitLog(t, "server ready", 15*time.Second)
			if status := getStatus(t, "http://"+srv.address+"/readyz"); status != http.StatusOK {
				t.Fatalf("GET /readyz = %d, want 200", status)
			}

			pool := openAdminPool(t, databaseURL)
			got := auditPartitions(t, pool)
			want := expectedAuditPartitions(time.Now())
			if !slices.Equal(got, want) {
				t.Errorf("audit partitions after startup = %v, want %v", got, want)
			}
			rows := testaudit.Rows(t, pool)
			testaudit.CheckLeaks(t, checker, rows)
			checker.Check(t, "server logs", srv.logs.String())
		})
	}

	t.Run("fresh database migrated at startup has partitions", func(t *testing.T) {
		databaseURL := testdb.EmptyURL(t)
		srv := launchServerWithEnv(t, bin, cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
			"SCYTALE_ROOT_KEY="+testRootKeyHex,
			"SCYTALE_PUBLIC_URL=https://scytale.example.com",
			"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
		))
		defer srv.stop()
		srv.waitLog(t, "server ready", 15*time.Second)
		pool := openAdminPool(t, databaseURL)
		got := auditPartitions(t, pool)
		want := expectedAuditPartitions(time.Now())
		if !slices.Equal(got, want) {
			t.Errorf("audit partitions after startup migration = %v, want %v", got, want)
		}
	})

	t.Run("invalid retention is a configuration error naming the setting", func(t *testing.T) {
		databaseURL := testdb.URL(t)
		code, _, stderr := runBinary(t, bin, nil, cleanEnv(
			"SCYTALE_DATABASE_URL="+databaseURL,
			"SCYTALE_ROOT_KEY="+testRootKeyHex,
			"SCYTALE_PUBLIC_URL=https://scytale.example.com",
			"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
			"SCYTALE_AUDIT_RETENTION_DAYS=29",
		))
		if code == 0 {
			t.Fatalf("server exited 0 with retention 29; logs: %s", stderr)
		}
		var configErr string
		for _, entry := range parseBinaryLogs(t, stderr) {
			if entry.Msg == "configuration error" {
				configErr = entry.Error
			}
			if entry.Msg == "server starting" || entry.Msg == "server ready" {
				t.Errorf("server started despite invalid retention: %s", entry.Msg)
			}
		}
		if !strings.Contains(configErr, "SCYTALE_AUDIT_RETENTION_DAYS") {
			t.Errorf("configuration error %q does not name SCYTALE_AUDIT_RETENTION_DAYS", configErr)
		}
	})
}

func TestBinaryRefusesStartupWhenRoleDoesNotOwnAuditLog(t *testing.T) {
	bin := buildServer(t)
	otherRole, _ := createBinaryTestRole(t, "audit_other", false)
	databaseURL := testdb.URL(t)
	pool := openAdminPool(t, databaseURL)
	if _, err := pool.Exec(context.Background(), "ALTER TABLE audit_log OWNER TO "+pgx.Identifier{otherRole}.Sanitize()); err != nil {
		t.Fatalf("change audit_log owner: %v", err)
	}

	code, stdout, stderr := runBinary(t, bin, nil, cleanEnv(
		"SCYTALE_DATABASE_URL="+databaseURL,
		"SCYTALE_ROOT_KEY="+testRootKeyHex,
		"SCYTALE_PUBLIC_URL=https://scytale.example.com",
		"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
	))
	if code == 0 {
		t.Fatalf("server exited 0 although its role does not own audit_log; logs: %s", stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}
	for _, entry := range parseBinaryLogs(t, stderr) {
		if entry.Msg == "server ready" {
			t.Error("server became ready although its role does not own audit_log")
		}
	}
	startupErr := startupErrorMessage(t, stderr)
	for _, want := range []string{"must own", "audit_log", otherRole} {
		if !strings.Contains(startupErr, want) {
			t.Errorf("startup error %q does not contain %q", startupErr, want)
		}
	}
}

func TestBinaryRefusesStartupWhenRoleDoesNotOwnAPartition(t *testing.T) {
	bin := buildServer(t)
	otherRole, _ := createBinaryTestRole(t, "audit_part_other", false)
	databaseURL := testdb.URL(t)

	// First start creates the partitions, then stop the server so the test can
	// give one partition to another role while the parent stays with us.
	srv := launchServerWithEnv(t, bin, cleanEnv(
		"SCYTALE_DATABASE_URL="+databaseURL,
		"SCYTALE_ROOT_KEY="+testRootKeyHex,
		"SCYTALE_PUBLIC_URL=https://scytale.example.com",
		"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
	))
	srv.waitLog(t, "server ready", 15*time.Second)
	srv.stop()

	pool := openAdminPool(t, databaseURL)
	partitions := auditPartitions(t, pool)
	if len(partitions) == 0 {
		t.Fatal("server startup created no audit partitions")
	}
	child := partitions[0]
	if _, err := pool.Exec(context.Background(), "ALTER TABLE "+child+" OWNER TO "+pgx.Identifier{otherRole}.Sanitize()); err != nil {
		t.Fatalf("change %s owner: %v", child, err)
	}

	code, _, stderr := runBinary(t, bin, nil, cleanEnv(
		"SCYTALE_DATABASE_URL="+databaseURL,
		"SCYTALE_ROOT_KEY="+testRootKeyHex,
		"SCYTALE_PUBLIC_URL=https://scytale.example.com",
		"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
	))
	if code == 0 {
		t.Fatalf("server exited 0 although another role owns partition %s; logs: %s", child, stderr)
	}
	startupErr := startupErrorMessage(t, stderr)
	for _, want := range []string{"must own", child, otherRole} {
		if !strings.Contains(startupErr, want) {
			t.Errorf("startup error %q does not contain %q", startupErr, want)
		}
	}
}

func TestBinaryMigrateSeparateRoleTransfersAuditOwnership(t *testing.T) {
	bin := buildServer(t)
	ctx := context.Background()

	t.Run("migrate with server role transfers ownership so the server starts", func(t *testing.T) {
		migrateRole, migratePassword := createBinaryTestRole(t, "audit_migrator", true)
		serverRole, serverPassword := createBinaryTestRole(t, "audit_server", false)
		databaseURL := testdb.EmptyURL(t)
		migrateURL := roleDatabaseURL(t, databaseURL, migrateRole, migratePassword)
		serverURL := roleDatabaseURL(t, databaseURL, serverRole, serverPassword)

		code, _, stderr := runBinary(t, bin, []string{"migrate"}, cleanEnv(
			"SCYTALE_MIGRATE_DATABASE_URL="+migrateURL,
			"SCYTALE_DATABASE_URL="+serverURL,
		))
		if code != 0 {
			t.Fatalf("migrate exit = %d, want 0; logs: %s", code, stderr)
		}
		pool := openAdminPool(t, databaseURL)
		if got := testTableOwner(t, pool, "audit_log"); got != serverRole {
			t.Fatalf("audit_log owner after migrate = %q, want server role %q", got, serverRole)
		}

		// The running server needs ordinary privileges on the rest of the
		// schema and CREATE on public to add partitions; ownership of
		// audit_log is what it already has from migrate.
		role := pgx.Identifier{serverRole}.Sanitize()
		for _, statement := range []string{
			"GRANT USAGE, CREATE ON SCHEMA public TO " + role,
			"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO " + role,
		} {
			if _, err := pool.Exec(ctx, statement); err != nil {
				t.Fatalf("grant server role privileges: %v", err)
			}
		}

		srv := launchServerWithEnv(t, bin, cleanEnv(
			"SCYTALE_DATABASE_URL="+serverURL,
			"SCYTALE_ROOT_KEY="+testRootKeyHex,
			"SCYTALE_PUBLIC_URL=https://scytale.example.com",
			"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
		))
		defer srv.stop()
		srv.waitLog(t, "server ready", 15*time.Second)
		if status := getStatus(t, "http://"+srv.address+"/readyz"); status != http.StatusOK {
			t.Fatalf("GET /readyz = %d, want 200", status)
		}
		if got := testTableOwner(t, pool, "audit_log"); got != serverRole {
			t.Errorf("audit_log owner after server start = %q, want %q", got, serverRole)
		}
		partitions := auditPartitions(t, pool)
		if len(partitions) == 0 {
			t.Fatal("server startup created no audit partitions")
		}
		for _, partition := range partitions {
			if got := testTableOwner(t, pool, partition); got != serverRole {
				t.Errorf("owner of partition %s = %q, want server role %q", partition, got, serverRole)
			}
		}
	})

	t.Run("migrate without the server URL leaves ownership with the migrate role and the server refuses", func(t *testing.T) {
		migrateRole, migratePassword := createBinaryTestRole(t, "audit_migrator", true)
		serverRole, serverPassword := createBinaryTestRole(t, "audit_server", false)
		databaseURL := testdb.EmptyURL(t)
		migrateURL := roleDatabaseURL(t, databaseURL, migrateRole, migratePassword)
		serverURL := roleDatabaseURL(t, databaseURL, serverRole, serverPassword)

		code, _, stderr := runBinary(t, bin, []string{"migrate"}, cleanEnv(
			"SCYTALE_MIGRATE_DATABASE_URL="+migrateURL,
		))
		if code != 0 {
			t.Fatalf("migrate exit = %d, want 0; logs: %s", code, stderr)
		}
		pool := openAdminPool(t, databaseURL)
		if got := testTableOwner(t, pool, "audit_log"); got != migrateRole {
			t.Fatalf("audit_log owner without server URL = %q, want migrate role %q", got, migrateRole)
		}
		role := pgx.Identifier{serverRole}.Sanitize()
		for _, statement := range []string{
			"GRANT USAGE, CREATE ON SCHEMA public TO " + role,
			"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO " + role,
		} {
			if _, err := pool.Exec(ctx, statement); err != nil {
				t.Fatalf("grant server role privileges: %v", err)
			}
		}

		code, _, stderr = runBinary(t, bin, nil, cleanEnv(
			"SCYTALE_DATABASE_URL="+serverURL,
			"SCYTALE_ROOT_KEY="+testRootKeyHex,
			"SCYTALE_PUBLIC_URL=https://scytale.example.com",
			"SCYTALE_LISTEN_ADDR=127.0.0.1:0",
		))
		if code == 0 {
			t.Fatalf("server exited 0 although it does not own audit_log; logs: %s", stderr)
		}
		startupErr := startupErrorMessage(t, stderr)
		for _, want := range []string{"must own", migrateRole, serverRole} {
			if !strings.Contains(startupErr, want) {
				t.Errorf("startup error %q does not contain %q", startupErr, want)
			}
		}
	})
}
