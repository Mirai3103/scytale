package audit_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/auditest"
	"github.com/Mirai3103/scytale/internal/config"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func assertPartitions(t *testing.T, pool *pgxpool.Pool, want ...string) {
	t.Helper()
	got := partitionNames(t, pool)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("partitions = %v, want %v", got, want)
	}
}

func TestEnsurePartitionsCreatesCurrentAndNextTwoMonths(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t, testdb.URL(t))
	clock := newFakeClock(time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC))
	svc := newService(pool, clock, 365, nil)

	for range 2 { // idempotent
		if err := svc.EnsurePartitions(ctx); err != nil {
			t.Fatalf("EnsurePartitions() error = %v", err)
		}
	}
	assertPartitions(t, pool, "audit_log_2026_11", "audit_log_2026_12", "audit_log_2027_01")
}

func TestTickCreatesMonthsAheadAndDropsExpiredPartitions(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t, testdb.URL(t))
	clock := newFakeClock(time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC))
	svc := newService(pool, clock, 30, nil)
	if err := svc.EnsurePartitions(ctx); err != nil {
		t.Fatalf("EnsurePartitions() error = %v", err)
	}
	assertPartitions(t, pool, "audit_log_2026_01", "audit_log_2026_02", "audit_log_2026_03")

	clock.Set(time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
	if err := svc.Tick(ctx); err != nil {
		t.Fatalf("Tick() error = %v", err)
	}
	// cutoff month = month(2026-04-15 - 30d) = 2026-03, so January and February expire.
	assertPartitions(t, pool, "audit_log_2026_03", "audit_log_2026_04", "audit_log_2026_05", "audit_log_2026_06")

	rows := testaudit.Rows(t, pool)
	if len(rows) != 2 {
		t.Fatalf("partition_dropped rows = %d, want 2: %+v", len(rows), rows)
	}
	byPartition := map[string]testaudit.Row{}
	for _, row := range rows {
		if row.EventType != string(audit.TypeAuditPartitionDropped) || row.Outcome != "success" ||
			row.Scope != "instance" || row.ActorKind != "system" || row.ActorID != "" || row.ActorName != "" {
			t.Errorf("partition_dropped event = %+v", row)
		}
		if row.RepeatCount != 1 {
			t.Errorf("partition_dropped repeat_count = %d, want 1", row.RepeatCount)
		}
		if row.Partition != "audit_log_2026_04" {
			t.Errorf("partition_dropped row partition = %q, want the current partition audit_log_2026_04", row.Partition)
		}
		if !row.OccurredAt.Equal(clock.Now()) {
			t.Errorf("partition_dropped occurred_at = %v, want %v", row.OccurredAt, clock.Now())
		}
		var payload struct {
			PartitionName string `json:"partition_name"`
			Period        string `json:"period"`
		}
		if err := json.Unmarshal([]byte(row.Payload), &payload); err != nil {
			t.Fatalf("decode payload %s: %v", row.Payload, err)
		}
		if payload.PartitionName != row.TargetName {
			t.Errorf("payload partition_name = %q, target name = %q", payload.PartitionName, row.TargetName)
		}
		byPartition[payload.PartitionName] = row
	}
	wantPayload := map[string]string{
		"audit_log_2026_01": "2026-01",
		"audit_log_2026_02": "2026-02",
	}
	for name, period := range wantPayload {
		row, ok := byPartition[name]
		if !ok {
			t.Fatalf("no partition_dropped event for %s: %+v", name, rows)
		}
		var payload struct {
			Period string `json:"period"`
		}
		_ = json.Unmarshal([]byte(row.Payload), &payload)
		if payload.Period != period {
			t.Errorf("%s period = %q, want %q", name, payload.Period, period)
		}
	}
}

func TestRetentionBoundaryUsesWholeUTCMonths(t *testing.T) {
	ctx := context.Background()

	t.Run("cutoff exactly at month start expires the previous month", func(t *testing.T) {
		pool := openPool(t, testdb.URL(t))
		clock := newFakeClock(time.Date(2025, 11, 15, 0, 0, 0, 0, time.UTC))
		svc := newService(pool, clock, 30, nil)
		if err := svc.EnsurePartitions(ctx); err != nil { // 2025_11, 2025_12, 2026_01
			t.Fatalf("EnsurePartitions() error = %v", err)
		}
		// now - 30d = 2026-01-01T00:00:00Z: December 2025 ends exactly at
		// cutoff, so its whole month lies before cutoff and it expires.
		clock.Set(time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC))
		if err := svc.Tick(ctx); err != nil {
			t.Fatalf("Tick() error = %v", err)
		}
		assertPartitions(t, pool, "audit_log_2026_01", "audit_log_2026_02", "audit_log_2026_03")
		rows := testaudit.Rows(t, pool)
		names := map[string]bool{}
		for _, row := range rows {
			var payload struct {
				PartitionName string `json:"partition_name"`
			}
			_ = json.Unmarshal([]byte(row.Payload), &payload)
			names[payload.PartitionName] = true
		}
		if !names["audit_log_2025_11"] || !names["audit_log_2025_12"] {
			t.Errorf("dropped partitions = %v, want 2025_11 and 2025_12", names)
		}
	})

	t.Run("cutoff just before month start keeps that month", func(t *testing.T) {
		pool := openPool(t, testdb.URL(t))
		clock := newFakeClock(time.Date(2025, 11, 15, 0, 0, 0, 0, time.UTC))
		svc := newService(pool, clock, 30, nil)
		if err := svc.EnsurePartitions(ctx); err != nil {
			t.Fatalf("EnsurePartitions() error = %v", err)
		}
		// now - 30d = 2025-12-31T23:59:59Z: December is still partly in
		// retention, so only November expires.
		clock.Set(time.Date(2026, 1, 30, 23, 59, 59, 0, time.UTC))
		if err := svc.Tick(ctx); err != nil {
			t.Fatalf("Tick() error = %v", err)
		}
		assertPartitions(t, pool, "audit_log_2025_12", "audit_log_2026_01", "audit_log_2026_02", "audit_log_2026_03")
		rows := testaudit.Rows(t, pool)
		if len(rows) != 1 || rows[0].TargetName != "audit_log_2025_11" {
			t.Fatalf("partition_dropped rows = %+v, want only audit_log_2025_11", rows)
		}
	})

	t.Run("keep forever drops nothing", func(t *testing.T) {
		pool := openPool(t, testdb.URL(t))
		clock := newFakeClock(time.Date(2025, 11, 15, 0, 0, 0, 0, time.UTC))
		svc := newService(pool, clock, 0, nil)
		if err := svc.EnsurePartitions(ctx); err != nil {
			t.Fatalf("EnsurePartitions() error = %v", err)
		}
		clock.Set(time.Date(2027, 4, 15, 12, 0, 0, 0, time.UTC))
		if err := svc.Tick(ctx); err != nil {
			t.Fatalf("Tick() error = %v", err)
		}
		assertPartitions(t, pool,
			"audit_log_2025_11", "audit_log_2025_12", "audit_log_2026_01",
			"audit_log_2027_04", "audit_log_2027_05", "audit_log_2027_06")
		requireRowCount(t, pool, 0)
	})
}

func TestHugeRetentionDoesNotOverflow(t *testing.T) {
	ctx := context.Background()
	for _, days := range []int{106752, 365000, 1000000} {
		t.Run(fmt.Sprintf("%d days", days), func(t *testing.T) {
			pool := openPool(t, testdb.URL(t))
			clock := newFakeClock(time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC))
			svc := newService(pool, clock, days, nil)
			if err := svc.EnsurePartitions(ctx); err != nil {
				t.Fatalf("EnsurePartitions() error = %v", err)
			}
			if err := svc.Tick(ctx); err != nil {
				t.Fatalf("Tick() error = %v", err)
			}
			assertPartitions(t, pool, "audit_log_2026_04", "audit_log_2026_05", "audit_log_2026_06")
			requireRowCount(t, pool, 0)
		})
	}
}

func TestNonUTCClockUsesUTCMonth(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t, testdb.URL(t))
	// 23:30 on January 31 in UTC-5 is 04:30 on February 1 in UTC.
	nonUTC := time.Date(2026, 1, 31, 23, 30, 0, 0, time.FixedZone("UTC-5", -5*60*60))
	svc := audit.New(pool, audit.Options{
		RetentionDays: 365,
		Now:           func() time.Time { return nonUTC },
	})
	if err := svc.EnsurePartitions(ctx); err != nil {
		t.Fatalf("EnsurePartitions() error = %v", err)
	}
	assertPartitions(t, pool, "audit_log_2026_02", "audit_log_2026_03", "audit_log_2026_04")
}

func openPoolWithSearchPath(t *testing.T, databaseURL, searchPath string) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		t.Fatalf("parse database URL: %v", err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = searchPath
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open pool with search_path %q: %v", searchPath, err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(context.Background()); err != nil {
		t.Fatalf("ping pool with search_path %q: %v", searchPath, err)
	}
	return pool
}

func schemaPartitions(t *testing.T, pool *pgxpool.Pool, schema string) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(), `
		SELECT c.relname
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1 AND c.relkind = 'r' AND c.relname LIKE 'audit_log_%'
		ORDER BY c.relname`, schema)
	if err != nil {
		t.Fatalf("list partitions in schema %s: %v", schema, err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan partition name: %v", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("list partitions in schema %s: %v", schema, err)
	}
	return names
}

func TestPartitionManagementUsesResolvedSchemaNotSearchPath(t *testing.T) {
	ctx := context.Background()
	// Create the role before the test database so it is dropped after the
	// database that holds objects it owns.
	role := newTestRole(t, "audit_alt_owner")
	baseURL := testdb.EmptyURL(t)
	adminPool := openPool(t, baseURL)
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA audit_home; CREATE SCHEMA decoy`); err != nil {
		t.Fatalf("create schemas: %v", err)
	}
	homePool := openPoolWithSearchPath(t, baseURL, "audit_home, public")
	if err := postgres.Migrate(ctx, homePool); err != nil {
		t.Fatalf("migrate into audit_home: %v", err)
	}
	clock := newFakeClock(time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC))
	if err := newService(homePool, clock, 30, nil).EnsurePartitions(ctx); err != nil {
		t.Fatalf("EnsurePartitions() error = %v", err)
	}
	if got, want := schemaPartitions(t, adminPool, "audit_home"), []string{"audit_log_2026_01", "audit_log_2026_02", "audit_log_2026_03"}; !slices.Equal(got, want) {
		t.Fatalf("audit_home partitions = %v, want %v", got, want)
	}

	// Decoy tables with partition names in the schema that comes first on the
	// server's search_path must never be targeted by partition DDL.
	if _, err := adminPool.Exec(ctx, `
		CREATE TABLE decoy.audit_log_2026_01 (keep integer);
		CREATE TABLE decoy.audit_log_2026_02 (keep integer);`); err != nil {
		t.Fatalf("create decoy tables: %v", err)
	}
	var decoyOwnerBefore string
	if err := adminPool.QueryRow(ctx, `
		SELECT pg_get_userbyid(c.relowner)
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'decoy' AND c.relname = 'audit_log_2026_01'`).Scan(&decoyOwnerBefore); err != nil {
		t.Fatalf("read decoy owner: %v", err)
	}

	pool := openPoolWithSearchPath(t, baseURL, "decoy, audit_home")
	clock.Set(time.Date(2026, 4, 15, 0, 0, 0, 0, time.UTC))
	svc := newService(pool, clock, 30, nil)
	if err := svc.Tick(ctx); err != nil {
		t.Fatalf("Tick() error = %v", err)
	}

	if got, want := schemaPartitions(t, adminPool, "decoy"), []string{"audit_log_2026_01", "audit_log_2026_02"}; !slices.Equal(got, want) {
		t.Errorf("decoy tables = %v, want %v untouched (no future partitions created there, no decoy table dropped)", got, want)
	}
	if got, want := schemaPartitions(t, adminPool, "audit_home"), []string{"audit_log_2026_03", "audit_log_2026_04", "audit_log_2026_05", "audit_log_2026_06"}; !slices.Equal(got, want) {
		t.Errorf("audit_home partitions = %v, want %v", got, want)
	}
	rows := requireRowCount(t, pool, 2)
	for _, row := range rows {
		if row.EventType != string(audit.TypeAuditPartitionDropped) || !strings.HasSuffix(row.Partition, "audit_home.audit_log_2026_04") && row.Partition != "audit_log_2026_04" {
			t.Errorf("partition_dropped row = %+v, want an event in the current audit_home partition", row)
		}
	}

	// Ownership transfer must alter the audit_home relations, never the decoy
	// tables shadowing their names.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := audit.TransferOwnership(ctx, tx, role); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("TransferOwnership() error = %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	for _, table := range []string{"audit_home.audit_log", "audit_home.audit_log_2026_03", "audit_home.audit_log_2026_04"} {
		if got := tableOwner(t, adminPool, table); got != role {
			t.Errorf("owner of %s = %q, want %q", table, got, role)
		}
	}
	for _, table := range []string{"decoy.audit_log_2026_01", "decoy.audit_log_2026_02"} {
		if got := tableOwner(t, adminPool, table); got != decoyOwnerBefore {
			t.Errorf("owner of decoy table %s = %q, want unchanged %q", table, got, decoyOwnerBefore)
		}
	}
}

func TestCheckOwnershipRequiresServerRoleToOwnPartitions(t *testing.T) {
	ctx := context.Background()
	other := newTestRole(t, "audit_part_owner")
	pool := openPool(t, testdb.URL(t))
	clock := newFakeClock(time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC))
	if err := newService(pool, clock, 365, nil).EnsurePartitions(ctx); err != nil {
		t.Fatalf("EnsurePartitions() error = %v", err)
	}
	if _, err := pool.Exec(ctx, "ALTER TABLE audit_log_2026_01 OWNER TO "+pgx.Identifier{other}.Sanitize()); err != nil {
		t.Fatalf("change partition owner: %v", err)
	}
	err := audit.CheckOwnership(ctx, pool)
	if err == nil {
		t.Fatal("CheckOwnership() error = nil when another role owns a child partition")
	}
	for _, want := range []string{"must own", "audit_log_2026_01", other} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("CheckOwnership() error = %q, want it to contain %q", err, want)
		}
	}
}

func setupRetentionScenario(t *testing.T) (*audit.Service, *pgxpool.Pool, *fakeClock) {
	t.Helper()
	pool := openPool(t, testdb.URL(t))
	clock := newFakeClock(time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC))
	svc := newService(pool, clock, 30, nil)
	if err := svc.EnsurePartitions(context.Background()); err != nil {
		t.Fatalf("EnsurePartitions() error = %v", err)
	}
	clock.Set(time.Date(2026, 4, 15, 0, 0, 0, 0, time.UTC))
	return svc, pool, clock
}

func TestPartitionDropRollsBackWhenAuditInsertFails(t *testing.T) {
	ctx := context.Background()
	svc, pool, _ := setupRetentionScenario(t)
	auditest.ForceInsertFailure(t, pool, audit.TypeAuditPartitionDropped)

	if err := svc.Tick(ctx); err == nil {
		t.Fatal("Tick() error = nil although the audit insert was forced to fail")
	}
	// Each drop and its event roll back together, but partition creation was
	// committed first and remains.
	assertPartitions(t, pool,
		"audit_log_2026_01", "audit_log_2026_02", "audit_log_2026_03",
		"audit_log_2026_04", "audit_log_2026_05", "audit_log_2026_06")
	requireRowCount(t, pool, 0)
}

func TestPartitionDropFailureWritesNoEvent(t *testing.T) {
	ctx := context.Background()
	svc, pool, _ := setupRetentionScenario(t)

	// A dependent view makes DROP TABLE on the expired partition fail.
	if _, err := pool.Exec(ctx, `CREATE VIEW keep_january AS SELECT id FROM audit_log_2026_01`); err != nil {
		t.Fatalf("create dependent view: %v", err)
	}
	err := svc.Tick(ctx)
	if err == nil {
		t.Fatal("Tick() error = nil although the partition drop failed")
	}
	if !strings.Contains(err.Error(), "audit_log_2026_01") {
		t.Errorf("Tick() error = %q, want it to name audit_log_2026_01", err)
	}
	// The failed drop and its event rolled back, while partition creation and
	// the other expired partition's drop committed in their own transactions.
	assertPartitions(t, pool,
		"audit_log_2026_01", "audit_log_2026_03",
		"audit_log_2026_04", "audit_log_2026_05", "audit_log_2026_06")
	rows := requireRowCount(t, pool, 1)
	if rows[0].EventType != string(audit.TypeAuditPartitionDropped) || rows[0].TargetName != "audit_log_2026_02" || rows[0].Partition != "audit_log_2026_04" {
		t.Errorf("partition_dropped row = %+v, want only audit_log_2026_02 dropped", rows[0])
	}

	if _, err := pool.Exec(ctx, `DROP VIEW keep_january`); err != nil {
		t.Fatalf("drop dependent view: %v", err)
	}
	if err := svc.Tick(ctx); err != nil {
		t.Fatalf("Tick() after removing the blocker error = %v", err)
	}
	assertPartitions(t, pool, "audit_log_2026_03", "audit_log_2026_04", "audit_log_2026_05", "audit_log_2026_06")
	rows = requireRowCount(t, pool, 2)
	seen := map[string]bool{}
	for _, row := range rows {
		if row.EventType != string(audit.TypeAuditPartitionDropped) || row.Partition != "audit_log_2026_04" {
			t.Errorf("partition_dropped row = %+v", row)
		}
		seen[row.TargetName] = true
	}
	if !seen["audit_log_2026_01"] || !seen["audit_log_2026_02"] {
		t.Errorf("partition_dropped targets = %v, want audit_log_2026_01 and audit_log_2026_02", seen)
	}
}

func TestConcurrentTicksAndEnsurePartitionsAreSerialized(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t, testdb.URL(t))

	// Two replicas ensuring partitions on a fresh migrated database.
	clock := newFakeClock(time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC))
	replicas := []*audit.Service{
		newService(pool, clock, 30, nil),
		newService(pool, clock, 30, nil),
	}
	errs := make(chan error, len(replicas))
	var wg sync.WaitGroup
	for _, replica := range replicas {
		wg.Add(1)
		go func(svc *audit.Service) {
			defer wg.Done()
			errs <- svc.EnsurePartitions(ctx)
		}(replica)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent EnsurePartitions() error = %v", err)
		}
	}
	assertPartitions(t, pool, "audit_log_2026_01", "audit_log_2026_02", "audit_log_2026_03")

	// Two replicas ticking at the same time with expired partitions.
	clock.Set(time.Date(2026, 4, 15, 0, 0, 0, 0, time.UTC))
	errs = make(chan error, len(replicas))
	start := make(chan struct{})
	for _, replica := range replicas {
		wg.Add(1)
		go func(svc *audit.Service) {
			defer wg.Done()
			<-start
			errs <- svc.Tick(ctx)
		}(replica)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Tick() error = %v", err)
		}
	}
	assertPartitions(t, pool, "audit_log_2026_03", "audit_log_2026_04", "audit_log_2026_05", "audit_log_2026_06")
	rows := requireRowCount(t, pool, 2)
	seen := map[string]int{}
	for _, row := range rows {
		if row.EventType != string(audit.TypeAuditPartitionDropped) {
			t.Errorf("unexpected event %+v", row)
		}
		seen[row.TargetName]++
	}
	for _, name := range []string{"audit_log_2026_01", "audit_log_2026_02"} {
		if seen[name] != 1 {
			t.Errorf("partition_dropped events for %s = %d, want exactly 1 per dropped partition", name, seen[name])
		}
	}
}

func newTestRole(t *testing.T, prefix string) string {
	t.Helper()
	adminURL := strings.TrimSpace(config.TestDatabaseURL())
	if adminURL == "" {
		t.Fatal("SCYTALE_TEST_DATABASE_URL is required for role tests")
	}
	adminPool := openPool(t, adminURL)
	name := prefix + "_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	if _, err := adminPool.Exec(context.Background(), "CREATE ROLE "+pgx.Identifier{name}.Sanitize()+" LOGIN"); err != nil {
		t.Fatalf("create test role %s: %v", name, err)
	}
	t.Cleanup(func() {
		if _, err := adminPool.Exec(context.Background(), "DROP ROLE IF EXISTS "+pgx.Identifier{name}.Sanitize()); err != nil {
			t.Errorf("drop test role %s: %v", name, err)
		}
	})
	return name
}

func tableOwner(t *testing.T, pool *pgxpool.Pool, table string) string {
	t.Helper()
	var owner string
	if err := pool.QueryRow(context.Background(), `
		SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = to_regclass($1)`, table).Scan(&owner); err != nil {
		t.Fatalf("read owner of %s: %v", table, err)
	}
	return owner
}

func TestCheckOwnershipRequiresServerRoleToOwnAuditLog(t *testing.T) {
	ctx := context.Background()
	other := newTestRole(t, "audit_owner")
	pool := openPool(t, testdb.URL(t))

	if err := audit.CheckOwnership(ctx, pool); err != nil {
		t.Fatalf("CheckOwnership() as table owner error = %v, want nil", err)
	}
	if _, err := pool.Exec(ctx, "ALTER TABLE audit_log OWNER TO "+pgx.Identifier{other}.Sanitize()); err != nil {
		t.Fatalf("change audit_log owner: %v", err)
	}
	err := audit.CheckOwnership(ctx, pool)
	if err == nil {
		t.Fatal("CheckOwnership() error = nil when another role owns audit_log")
	}
	for _, want := range []string{"must own", "audit_log", other} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("CheckOwnership() error = %q, want it to contain %q", err, want)
		}
	}

	t.Run("missing audit log table", func(t *testing.T) {
		emptyPool := openPool(t, testdb.EmptyURL(t))
		err := audit.CheckOwnership(ctx, emptyPool)
		if err == nil || !strings.Contains(err.Error(), "does not exist") {
			t.Errorf("CheckOwnership() on an empty database error = %v, want table missing", err)
		}
	})
}

func TestTransferOwnershipTransfersParentAndPartitions(t *testing.T) {
	ctx := context.Background()
	role := newTestRole(t, "audit_server")
	pool := openPool(t, testdb.URL(t))
	clock := newFakeClock(time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC))
	svc := newService(pool, clock, 365, nil)
	if err := svc.EnsurePartitions(ctx); err != nil {
		t.Fatalf("EnsurePartitions() error = %v", err)
	}
	var currentRole string
	if err := pool.QueryRow(ctx, `SELECT current_user`).Scan(&currentRole); err != nil {
		t.Fatalf("read current role: %v", err)
	}

	// Same role is a no-op.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := audit.TransferOwnership(ctx, tx, currentRole); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("TransferOwnership(same role) error = %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if got := tableOwner(t, pool, "audit_log"); got != currentRole {
		t.Fatalf("owner after no-op transfer = %q, want %q", got, currentRole)
	}

	// Transfer the parent and its partitions to the server role.
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := audit.TransferOwnership(ctx, tx, role); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("TransferOwnership() error = %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	for _, table := range []string{"audit_log", "audit_log_2026_01", "audit_log_2026_02", "audit_log_2026_03"} {
		if got := tableOwner(t, pool, table); got != role {
			t.Errorf("owner of %s = %q, want %q", table, got, role)
		}
	}

	// A missing target role is an error, not a silent skip.
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	missing := "audit_missing_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	err = audit.TransferOwnership(ctx, tx, missing)
	_ = tx.Rollback(ctx)
	if err == nil || !strings.Contains(err.Error(), missing) {
		t.Errorf("TransferOwnership(unknown role) error = %v, want error naming %q", err, missing)
	}

	// Running the transfer again when every relation is already owned by the
	// role skips them: ALTER TABLE ... OWNER TO would need ACCESS EXCLUSIVE
	// and block on the share lock held by holder, so a re-run that succeeds
	// immediately proves already-owned relations are not touched.
	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin lock holder: %v", err)
	}
	if _, err := holder.Exec(ctx, `SELECT 1 FROM audit_log_2026_01`); err != nil {
		_ = holder.Rollback(ctx)
		t.Fatalf("lock partition: %v", err)
	}
	tx, err = pool.Begin(ctx)
	if err != nil {
		_ = holder.Rollback(ctx)
		t.Fatalf("begin: %v", err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '200ms'`); err != nil {
		_ = tx.Rollback(ctx)
		_ = holder.Rollback(ctx)
		t.Fatalf("set lock timeout: %v", err)
	}
	if err := audit.TransferOwnership(ctx, tx, role); err != nil {
		_ = tx.Rollback(ctx)
		_ = holder.Rollback(ctx)
		t.Fatalf("TransferOwnership(already owned) error = %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		_ = holder.Rollback(ctx)
		t.Fatalf("commit: %v", err)
	}
	_ = holder.Rollback(ctx)

	// An empty role is rejected before touching the transaction.
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := audit.TransferOwnership(ctx, tx, ""); err == nil {
		t.Error("TransferOwnership(empty role) error = nil, want error")
	}
	var one int
	if err := tx.QueryRow(ctx, `SELECT 1`).Scan(&one); err != nil {
		t.Errorf("transaction was unusable after the empty-role check: %v", err)
	}
	_ = tx.Rollback(ctx)
}
