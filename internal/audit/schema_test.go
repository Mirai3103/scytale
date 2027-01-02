package audit_test

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func partitionNames(t *testing.T, pool *pgxpool.Pool) []string {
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
			t.Fatalf("scan partition name: %v", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("list audit partitions: %v", err)
	}
	return names
}

func TestSchemaIsPartitionedByMonthWithScopeChecksAndNoForeignKeys(t *testing.T) {
	ctx := context.Background()
	databaseURL := testdb.URL(t)
	pool := openPool(t, databaseURL)
	clock := newFakeClock(time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC))
	svc := newService(pool, clock, 365, nil)
	if err := svc.EnsurePartitions(ctx); err != nil {
		t.Fatalf("EnsurePartitions() error = %v", err)
	}

	// The parent is partitioned by RANGE on occurred_at.
	var strategy, partitionKey string
	if err := pool.QueryRow(ctx, `
		SELECT p.partstrat, a.attname
		FROM pg_partitioned_table p
		JOIN pg_attribute a ON a.attrelid = p.partrelid AND a.attnum = p.partattrs[0]
		WHERE p.partrelid = to_regclass('audit_log')`).Scan(&strategy, &partitionKey); err != nil {
		t.Fatalf("read partition key: %v", err)
	}
	if strategy != "r" || partitionKey != "occurred_at" {
		t.Fatalf("partitioning = strategy %q key %q, want range on occurred_at", strategy, partitionKey)
	}

	// Startup ensured the current UTC month and the next two.
	if got, want := strings.Join(partitionNames(t, pool), ","), "audit_log_2026_01,audit_log_2026_02,audit_log_2026_03"; got != want {
		t.Fatalf("partitions = %s, want %s", got, want)
	}

	// Inserting a current-month event lands in the current month's partition.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := svc.WriteChange(ctx, tx, logoutSuccess(t)); err != nil {
		t.Fatalf("WriteChange() error = %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	rows := testaudit.Rows(t, pool)
	if len(rows) != 1 {
		t.Fatalf("audit rows = %d, want 1", len(rows))
	}
	if rows[0].Partition != "audit_log_2026_01" {
		t.Errorf("row partition = %q, want audit_log_2026_01", rows[0].Partition)
	}

	// The primary key includes the partition key.
	pkRows, err := pool.Query(ctx, `
		SELECT a.attname
		FROM pg_index i
		JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
		WHERE i.indrelid = to_regclass('audit_log') AND i.indisprimary
		ORDER BY array_position(i.indkey, a.attnum)`)
	if err != nil {
		t.Fatalf("read primary key: %v", err)
	}
	defer pkRows.Close()
	var pkColumns []string
	for pkRows.Next() {
		var name string
		if err := pkRows.Scan(&name); err != nil {
			t.Fatalf("scan primary key: %v", err)
		}
		pkColumns = append(pkColumns, name)
	}
	if err := pkRows.Err(); err != nil {
		t.Fatalf("read primary key: %v", err)
	}
	if got, want := strings.Join(pkColumns, ","), "id,occurred_at"; got != want {
		t.Errorf("primary key columns = %s, want %s", got, want)
	}

	// No foreign keys on the parent or any partition (snapshots survive deletion).
	var foreignKeys int
	if err := pool.QueryRow(ctx, `
		SELECT count(*)
		FROM pg_constraint con
		WHERE con.contype = 'f'
		  AND (
		    con.conrelid = to_regclass('audit_log')
		    OR con.conrelid IN (SELECT inhrelid FROM pg_inherits WHERE inhparent = to_regclass('audit_log'))
		  )`).Scan(&foreignKeys); err != nil {
		t.Fatalf("count foreign keys: %v", err)
	}
	if foreignKeys != 0 {
		t.Errorf("audit_log foreign key count = %d, want 0", foreignKeys)
	}

	// Scope CHECK: exactly one scope, with the matching IDs.
	insert := func(scope string, org, proj any) error {
		id, err := uuid.NewV7()
		if err != nil {
			t.Fatalf("uuid.NewV7: %v", err)
		}
		_, err = pool.Exec(ctx, `
			INSERT INTO audit_log (id, occurred_at, event_type, outcome, scope, organization_id, project_id, actor_kind)
			VALUES ($1, $2, 'user.login', 'success', $3, $4, $5, 'system')`,
			id.String(), time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC), scope, org, proj)
		return err
	}
	valid := []struct {
		name      string
		scope     string
		org, proj any
	}{
		{"instance", "instance", nil, nil},
		{"organization", "organization", testOrgID, nil},
		{"project", "project", testOrgID, testProjID},
	}
	for _, tc := range valid {
		if err := insert(tc.scope, tc.org, tc.proj); err != nil {
			t.Errorf("valid %s scope insert error = %v", tc.name, err)
		}
	}
	invalid := []struct {
		name      string
		scope     string
		org, proj any
	}{
		{"instance with organization id", "instance", testOrgID, nil},
		{"instance with project id", "instance", nil, testProjID},
		{"organization without organization id", "organization", nil, nil},
		{"organization with project id", "organization", testOrgID, testProjID},
		{"project without organization id", "project", nil, testProjID},
		{"project without project id", "project", testOrgID, nil},
		{"unknown scope", "global", nil, nil},
	}
	for _, tc := range invalid {
		if err := insert(tc.scope, tc.org, tc.proj); err == nil {
			t.Errorf("invalid %s scope insert succeeded, want CHECK rejection", tc.name)
		}
	}

	// Actor identity CHECK: User and Machine Identity actors carry an ID and
	// a non-empty name; Server Operator, System and Unauthenticated actors
	// carry neither.
	actorInsert := func(kind string, actorID, actorName any) error {
		id, err := uuid.NewV7()
		if err != nil {
			t.Fatalf("uuid.NewV7: %v", err)
		}
		_, err = pool.Exec(ctx, `
			INSERT INTO audit_log (id, occurred_at, event_type, outcome, scope, actor_kind, actor_id, actor_name)
			VALUES ($1, $2, 'user.logout', 'success', 'instance', $3, $4, $5)`,
			id.String(), time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC), kind, actorID, actorName)
		return err
	}
	for _, tc := range []struct {
		name  string
		kind  string
		id    any
		actor any
	}{
		{"user", "user", testUserID, "ada@example.com"},
		{"machine identity", "machine_identity", testUserID, "ci-runner"},
		{"system", "system", nil, nil},
		{"unauthenticated", "unauthenticated", nil, nil},
		{"server operator", "server_operator", nil, nil},
	} {
		if err := actorInsert(tc.kind, tc.id, tc.actor); err != nil {
			t.Errorf("valid %s actor insert error = %v", tc.name, err)
		}
	}
	for _, tc := range []struct {
		name  string
		kind  string
		id    any
		actor any
	}{
		{"user without name", "user", testUserID, nil},
		{"user with empty name", "user", testUserID, ""},
		{"user without id", "user", nil, "ada@example.com"},
		{"system with name", "system", nil, "someone"},
		{"system with id", "system", testUserID, nil},
		{"server operator with name", "server_operator", nil, "operator"},
	} {
		if err := actorInsert(tc.kind, tc.id, tc.actor); err == nil {
			t.Errorf("invalid %s actor insert succeeded, want CHECK rejection", tc.name)
		}
	}

	// Repeat CHECK: an immediate row has repeat_count 1 and no collapsed
	// minute; a summary row is a failure whose occurred_at equals its
	// collapsed minute and repeat_count >= 1.
	repeatInsert := func(outcome string, occurredAt time.Time, repeat int, collapsed any) error {
		id, err := uuid.NewV7()
		if err != nil {
			t.Fatalf("uuid.NewV7: %v", err)
		}
		_, err = pool.Exec(ctx, `
			INSERT INTO audit_log (id, occurred_at, event_type, outcome, scope, actor_kind, repeat_count, collapsed_minute)
			VALUES ($1, $2, 'user.login', $3, 'instance', 'unauthenticated', $4, $5)`,
			id.String(), occurredAt, outcome, repeat, collapsed)
		return err
	}
	minute := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	if err := repeatInsert("success", minute.Add(10*time.Second), 1, nil); err != nil {
		t.Errorf("immediate repeat row error = %v", err)
	}
	if err := repeatInsert("failure", minute, 1, minute); err != nil {
		t.Errorf("summary repeat row with one repeat error = %v", err)
	}
	if err := repeatInsert("failure", minute, 2, minute); err != nil {
		t.Errorf("summary repeat row with two repeats error = %v", err)
	}
	if err := repeatInsert("failure", minute, 2, nil); err == nil {
		t.Error("immediate row with repeat_count 2 succeeded, want CHECK rejection")
	}
	if err := repeatInsert("failure", minute, 0, minute); err == nil {
		t.Error("summary row with repeat_count 0 succeeded, want CHECK rejection")
	}
	if err := repeatInsert("success", minute, 2, minute); err == nil {
		t.Error("success outcome with collapsed_minute succeeded, want CHECK rejection")
	}
	if err := repeatInsert("success", minute, 1, minute); err == nil {
		t.Error("success outcome with collapsed_minute and repeat_count 1 succeeded, want CHECK rejection")
	}
	if err := repeatInsert("failure", minute.Add(10*time.Second), 1, minute); err == nil {
		t.Error("summary row whose occurred_at differs from collapsed_minute succeeded, want CHECK rejection")
	}

	// Append-only API: the module exposes no update or delete for events.
	serviceType := reflect.TypeOf(&audit.Service{})
	for i := 0; i < serviceType.NumMethod(); i++ {
		name := strings.ToLower(serviceType.Method(i).Name)
		if strings.Contains(name, "update") || strings.Contains(name, "delete") || strings.Contains(name, "remove") {
			t.Errorf("audit.Service exposes mutation method %s; events are append-only", serviceType.Method(i).Name)
		}
	}
}
