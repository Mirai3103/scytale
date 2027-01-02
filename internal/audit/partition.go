package audit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// auditLogTable is the partitioned Audit Log parent.
	auditLogTable = "audit_log"
	// partitionNamePrefix names month partitions audit_log_YYYY_MM.
	partitionNamePrefix = "audit_log_"
	// partitionsAhead is how many future UTC months are kept created, so a
	// write never lands after startup has run past a month boundary.
	partitionsAhead = 2
	// partitionLockKey is the pg_advisory_xact_lock key that serializes
	// partition creation and drops across replicas. It is distinct from the
	// migration session lock and the keyring DEK lock.
	partitionLockKey int64 = 0x7363796175646974 // "scy audit"
)

// month is a UTC calendar month, the Audit Log partition unit.
type month struct {
	year  int
	month time.Month
}

func monthOf(t time.Time) month {
	utc := t.UTC()
	return month{year: utc.Year(), month: utc.Month()}
}

func (m month) start() time.Time {
	return time.Date(m.year, m.month, 1, 0, 0, 0, 0, time.UTC)
}

func (m month) next() month {
	if m.month == time.December {
		return month{year: m.year + 1, month: time.January}
	}
	return month{year: m.year, month: m.month + 1}
}

func (m month) add(n int) month {
	for range n {
		m = m.next()
	}
	return m
}

// String returns the UTC month as YYYY-MM.
func (m month) String() string {
	return fmt.Sprintf("%04d-%02d", m.year, int(m.month))
}

func (m month) partitionName() string {
	return partitionNamePrefix + fmt.Sprintf("%04d_%02d", m.year, int(m.month))
}

func (m month) before(other month) bool {
	return m.start().Before(other.start())
}

// parsePartitionName reverse-maps audit_log_YYYY_MM. Any other relation name
// under the parent is not managed by partition maintenance and is never dropped.
func parsePartitionName(name string) (month, bool) {
	rest, ok := strings.CutPrefix(name, partitionNamePrefix)
	if !ok {
		return month{}, false
	}
	parsed, err := time.Parse("2006_01", rest)
	if err != nil || parsed.Format("2006_01") != rest {
		return month{}, false
	}
	return month{year: parsed.Year(), month: parsed.Month()}, true
}

// relation identifies a database relation by schema and name. Dynamic DDL is
// always schema-qualified with it, so a search_path that puts another schema
// first can never create, drop or alter the wrong table.
type relation struct {
	schema string
	name   string
}

func (r relation) qualified() string {
	return pgx.Identifier{r.schema, r.name}.Sanitize()
}

func (r relation) displayName() string {
	if r.schema == "public" {
		return r.name
	}
	return r.schema + "." + r.name
}

// catalogQuerier is the query surface shared by a transaction and the pool
// for catalog reads.
type catalogQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// resolveAuditLog resolves the Audit Log parent to its schema and name
// through the connection's search_path. It reports found=false when the table
// does not exist.
func resolveAuditLog(ctx context.Context, q catalogQuerier) (relation, bool, error) {
	var rel relation
	err := q.QueryRow(ctx, `
		SELECT n.nspname, c.relname
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE c.oid = to_regclass($1)`, auditLogTable).Scan(&rel.schema, &rel.name)
	if errors.Is(err, pgx.ErrNoRows) {
		return relation{}, false, nil
	}
	if err != nil {
		return relation{}, false, fmt.Errorf("resolve audit log table: %w", err)
	}
	return rel, true, nil
}

// EnsurePartitions creates the current UTC month's partition and the next
// two months if they do not exist. Startup calls it before becoming ready, so
// a freshly migrated database has partitions before the first write. Concurrent
// callers serialize on the transaction-scoped partition advisory lock.
func (s *Service) EnsurePartitions(ctx context.Context) error {
	return s.ensurePartitions(ctx, s.now().UTC())
}

// ensurePartitions commits the current and next two months' partitions in
// their own transaction under the advisory lock. Partition creation is never
// rolled back by a failed retention drop.
func (s *Service) ensurePartitions(ctx context.Context, now time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin audit partition setup: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, partitionLockKey); err != nil {
		return fmt.Errorf("lock audit partitions: %w", err)
	}
	parent, found, err := resolveAuditLog(ctx, tx)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("audit log table %q does not exist", auditLogTable)
	}
	if err := ensurePartitionsTx(ctx, tx, parent, now); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit audit partition setup: %w", err)
	}
	return nil
}

func ensurePartitionsTx(ctx context.Context, tx pgx.Tx, parent relation, now time.Time) error {
	current := monthOf(now)
	for i := range partitionsAhead + 1 {
		m := current.add(i)
		from := m.start().Format(time.RFC3339)
		to := m.next().start().Format(time.RFC3339)
		statement := fmt.Sprintf(
			"CREATE TABLE IF NOT EXISTS %s PARTITION OF %s FOR VALUES FROM ('%s') TO ('%s')",
			pgx.Identifier{parent.schema, m.partitionName()}.Sanitize(),
			parent.qualified(),
			from,
			to,
		)
		if _, err := tx.Exec(ctx, statement); err != nil {
			return fmt.Errorf("create audit partition %s: %w", m.partitionName(), err)
		}
	}
	return nil
}

// expiredCutoffMonth returns the oldest UTC month kept under the retention
// setting, and whether retention is enabled at all.
//
// Retention rule: with retentionDays > 0, cutoff := now - retentionDays UTC
// calendar days. A month partition is expired when its whole month lies before
// cutoff, which is equivalent to its month start being before the UTC month
// containing cutoff. Events in the cutoff month stay until that month ends, so
// events can outlive the retention period by up to a month (ADR-0008).
// retentionDays == 0 keeps everything forever.
//
// AddDate does exact calendar-day arithmetic on the time struct instead of
// multiplying retentionDays by 24h in a time.Duration, which overflows int64
// at 106752 days and would move the cutoff centuries into the future.
func (s *Service) expiredCutoffMonth(now time.Time) (month, bool) {
	if s.retentionDays <= 0 {
		return month{}, false
	}
	cutoff := now.UTC().AddDate(0, 0, -s.retentionDays)
	return monthOf(cutoff), true
}

// maintainPartitions first commits the current and next two months'
// partitions in their own locked transaction, then drops each expired managed
// partition in its own locked transaction together with its
// audit_log.partition_dropped event (ADR-0008: the drop and its event share
// one transaction per partition). A drop failure therefore never undoes
// partition creation, and the remaining expired partitions are still tried;
// every failure is returned joined, and a failed partition writes no event.
// Replicas running concurrently serialize on the advisory lock in every
// transaction and skip partitions another replica already dropped.
func (s *Service) maintainPartitions(ctx context.Context, now time.Time) error {
	if err := s.ensurePartitions(ctx, now); err != nil {
		return err
	}
	cutoff, limited := s.expiredCutoffMonth(now)
	if !limited {
		return nil
	}
	relations, _, found, err := auditLogOwnership(ctx, s.pool)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("audit log table %q does not exist", auditLogTable)
	}
	var errs []error
	for _, item := range relations {
		if item.parent {
			continue
		}
		m, ok := parsePartitionName(item.relation.name)
		if !ok || !m.before(cutoff) {
			continue
		}
		if err := s.dropPartitionAndRecord(ctx, item.relation, m, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// dropPartitionAndRecord drops one expired partition table and inserts its
// audit_log.partition_dropped event in one transaction under the advisory
// lock. The event's occurred_at is now, so it routes to the current month's
// partition (just ensured above), never to the dropped partition. If another
// replica dropped the partition while the lock was awaited, it is a no-op.
func (s *Service) dropPartitionAndRecord(ctx context.Context, rel relation, m month, now time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin audit partition drop %s: %w", rel.displayName(), err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, partitionLockKey); err != nil {
		return fmt.Errorf("lock audit partitions: %w", err)
	}
	var exists bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind = 'r'
		)`, rel.schema, rel.name).Scan(&exists); err != nil {
		return fmt.Errorf("check audit partition %s: %w", rel.displayName(), err)
	}
	if !exists {
		return nil
	}
	if _, err := tx.Exec(ctx, "DROP TABLE "+rel.qualified()); err != nil {
		return fmt.Errorf("drop audit partition %s: %w", rel.displayName(), err)
	}
	event := AuditPartitionDropped{
		Snapshot: Snapshot{
			Outcome: OutcomeSuccess,
			Scope:   Scope{Kind: ScopeInstance},
			Actor:   Actor{Kind: ActorSystem},
			Target:  Target{Name: rel.name},
		},
		PartitionName: rel.name,
		Period:        m.String(),
	}
	if err := Validate(event); err != nil {
		return err
	}
	if err := insertEvent(ctx, tx, event, now, 1, nil); err != nil {
		return fmt.Errorf("record dropped audit partition %s: %w", rel.displayName(), err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit audit partition drop %s: %w", rel.displayName(), err)
	}
	return nil
}

// auditLogRelation is one relation returned by the ownership catalog read.
type auditLogRelation struct {
	relation relation
	owner    string
	parent   bool
}

// auditLogOwnership reads the parent and every direct child partition with
// their owner, the current role and whether each row is the parent. Rows are
// ordered children first and the parent last so ownership transfer never
// depends on relation name ordering.
func auditLogOwnership(ctx context.Context, q catalogQuerier) ([]auditLogRelation, string, bool, error) {
	rows, err := q.Query(ctx, `
		SELECT n.nspname, c.relname, pg_get_userbyid(c.relowner), current_user,
		       (c.oid = to_regclass($1)) AS is_parent
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE c.oid = to_regclass($1)
		   OR c.oid IN (SELECT i.inhrelid FROM pg_inherits i WHERE i.inhparent = to_regclass($1))
		ORDER BY (c.oid = to_regclass($1)), c.relname`, auditLogTable)
	if err != nil {
		return nil, "", false, fmt.Errorf("list audit log relations: %w", err)
	}
	defer rows.Close()
	var relations []auditLogRelation
	var current string
	for rows.Next() {
		var item auditLogRelation
		if err := rows.Scan(&item.relation.schema, &item.relation.name, &item.owner, &current, &item.parent); err != nil {
			return nil, "", false, fmt.Errorf("read audit log relation: %w", err)
		}
		relations = append(relations, item)
	}
	if err := rows.Err(); err != nil {
		return nil, "", false, fmt.Errorf("list audit log relations: %w", err)
	}
	if len(relations) == 0 {
		return nil, "", false, nil
	}
	return relations, current, true, nil
}

// CheckOwnership verifies that the server's database role owns the Audit Log
// table and every managed month partition. Only the owner can add and drop
// partitions (ADR-0010), so startup refuses to run otherwise. The returned
// error names the requirement and the non-owned relations with their owner
// roles, never a secret.
func CheckOwnership(ctx context.Context, pool *pgxpool.Pool) error {
	relations, current, found, err := auditLogOwnership(ctx, pool)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("audit log table %q does not exist", auditLogTable)
	}
	var problems []string
	for _, item := range relations {
		if !item.parent {
			if _, managed := parsePartitionName(item.relation.name); !managed {
				continue
			}
		}
		if item.owner != current {
			problems = append(problems, fmt.Sprintf("%s is owned by database role %q", item.relation.displayName(), item.owner))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("the server role %q must own the Audit Log table and its partitions to manage partitions; %s", current, strings.Join(problems, ", "))
	}
	return nil
}

// TransferOwnership gives the Audit Log table and every existing partition to
// role. It runs as a post-migration hook under the migration lock (migrate
// command with SCYTALE_MIGRATE_DATABASE_URL), so after a privileged role
// migrates, ownership ends with the server's role and the server can manage
// partitions. When the migrating role is already role it is a no-op; when the
// Audit Log table does not exist yet it is a no-op too.
//
// PostgreSQL does not propagate ALTER TABLE ... OWNER TO from a partitioned
// parent to its partitions, so every child is transferred explicitly. The
// catalog read orders children first and the parent last, and relations
// already owned by role are skipped so re-running migrate takes no lock on
// them.
func TransferOwnership(ctx context.Context, tx pgx.Tx, role string) error {
	if role == "" {
		return errors.New("audit log owner role is empty")
	}
	var current string
	if err := tx.QueryRow(ctx, `SELECT current_user`).Scan(&current); err != nil {
		return fmt.Errorf("read migration role: %w", err)
	}
	if current == role {
		return nil
	}
	var roleExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, role).Scan(&roleExists); err != nil {
		return fmt.Errorf("check audit log owner role: %w", err)
	}
	if !roleExists {
		return fmt.Errorf("audit log owner role %q does not exist", role)
	}
	relations, _, found, err := auditLogOwnership(ctx, tx)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	owner := pgx.Identifier{role}.Sanitize()
	for _, item := range relations {
		if item.owner == role {
			continue
		}
		statement := "ALTER TABLE " + item.relation.qualified() + " OWNER TO " + owner
		if _, err := tx.Exec(ctx, statement); err != nil {
			return fmt.Errorf("transfer audit log table %s to role %q: %w", item.relation.displayName(), role, err)
		}
	}
	return nil
}
