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
// under the parent is not managed by the partition timer and is never dropped.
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

// EnsurePartitions creates the current UTC month's partition and the next
// two months if they do not exist. Startup calls it before becoming ready, so
// a fresh migrated database has partitions before the first write. Concurrent
// callers serialize on the transaction-scoped partition advisory lock.
func (s *Service) EnsurePartitions(ctx context.Context) error {
	now := s.now().UTC()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin audit partition setup: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, partitionLockKey); err != nil {
		return fmt.Errorf("lock audit partitions: %w", err)
	}
	if err := ensurePartitionsTx(ctx, tx, now); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit audit partition setup: %w", err)
	}
	return nil
}

func ensurePartitionsTx(ctx context.Context, tx pgx.Tx, now time.Time) error {
	current := monthOf(now)
	for i := range partitionsAhead + 1 {
		m := current.add(i)
		from := m.start().Format(time.RFC3339)
		to := m.next().start().Format(time.RFC3339)
		statement := fmt.Sprintf(
			"CREATE TABLE IF NOT EXISTS %s PARTITION OF %s FOR VALUES FROM ('%s') TO ('%s')",
			pgx.Identifier{m.partitionName()}.Sanitize(),
			pgx.Identifier{auditLogTable}.Sanitize(),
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
// Retention rule: with retentionDays > 0, cutoff := now - retentionDays*24h.
// A month partition is expired when its whole month lies before cutoff, which
// is equivalent to its month start being before the UTC month containing
// cutoff. Events in the cutoff month stay until that month ends, so events can
// outlive the retention period by up to a month (ADR-0008). retentionDays == 0
// keeps everything forever.
func (s *Service) expiredCutoffMonth(now time.Time) (month, bool) {
	if s.retentionDays <= 0 {
		return month{}, false
	}
	cutoff := now.UTC().Add(-time.Duration(s.retentionDays) * 24 * time.Hour)
	return monthOf(cutoff), true
}

// maintainPartitions creates the current and next two months' partitions and
// drops expired managed partitions, each drop in the same transaction as its
// audit_log.partition_dropped event. The whole step holds the transaction
// advisory lock, so replicas running the timer concurrently do the work once:
// the loser waits and then observes the already-created or already-dropped
// partitions. A failure anywhere rolls the whole step back: if the event
// insert fails the drop is rolled back, and if a drop fails no event is
// written.
func (s *Service) maintainPartitions(ctx context.Context, now time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin audit partition maintenance: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, partitionLockKey); err != nil {
		return fmt.Errorf("lock audit partitions: %w", err)
	}
	if err := ensurePartitionsTx(ctx, tx, now); err != nil {
		return err
	}
	names, err := listChildPartitions(ctx, tx)
	if err != nil {
		return err
	}
	cutoff, limited := s.expiredCutoffMonth(now)
	for _, name := range names {
		m, ok := parsePartitionName(name)
		if !ok {
			continue
		}
		if limited && m.before(cutoff) {
			if err := dropPartitionAndRecord(ctx, tx, name, m, now); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit audit partition maintenance: %w", err)
	}
	return nil
}

func listChildPartitions(ctx context.Context, q rowsQuerier) ([]string, error) {
	rows, err := q.Query(ctx, `
		SELECT c.relname
		FROM pg_inherits i
		JOIN pg_class c ON c.oid = i.inhrelid
		WHERE i.inhparent = to_regclass($1)
		ORDER BY c.relname`, auditLogTable)
	if err != nil {
		return nil, fmt.Errorf("list audit partitions: %w", err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("read audit partition name: %w", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list audit partitions: %w", err)
	}
	return names, nil
}

// dropPartitionAndRecord drops one expired partition table and inserts its
// audit_log.partition_dropped event in tx. The event's occurred_at is now, so
// it routes to the current month's partition (just ensured above), never to
// the dropped partition.
func dropPartitionAndRecord(ctx context.Context, tx pgx.Tx, name string, m month, now time.Time) error {
	if _, err := tx.Exec(ctx, "DROP TABLE "+pgx.Identifier{name}.Sanitize()); err != nil {
		return fmt.Errorf("drop audit partition %s: %w", name, err)
	}
	event := AuditPartitionDropped{
		Snapshot: Snapshot{
			Outcome: OutcomeSuccess,
			Scope:   Scope{Kind: ScopeInstance},
			Actor:   Actor{Kind: ActorSystem},
			Target:  Target{Name: name},
		},
		PartitionName: name,
		Period:        m.String(),
	}
	if err := Validate(event); err != nil {
		return err
	}
	if err := insertEvent(ctx, tx, event, now, 1); err != nil {
		return fmt.Errorf("record dropped audit partition %s: %w", name, err)
	}
	return nil
}

// CheckOwnership verifies that the server's database role owns the Audit Log
// table. Only the owner can add and drop partitions (ADR-0010), so startup
// refuses to run otherwise. The returned error names the requirement and the
// roles involved, never a secret.
func CheckOwnership(ctx context.Context, pool *pgxpool.Pool) error {
	var owner, current string
	err := pool.QueryRow(ctx, `
		SELECT pg_get_userbyid(c.relowner), current_user
		FROM pg_class c
		WHERE c.oid = to_regclass($1)`, auditLogTable).Scan(&owner, &current)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("audit log table %q does not exist", auditLogTable)
	}
	if err != nil {
		return fmt.Errorf("check audit log table ownership: %w", err)
	}
	if owner != current {
		return fmt.Errorf("audit log table %q is owned by database role %q, but the server role %q must own it to manage partitions", auditLogTable, owner, current)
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
// parent to its partitions, so every child is transferred explicitly, children
// first and the parent last.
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
	names, err := auditLogRelations(ctx, tx)
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return nil
	}
	owner := pgx.Identifier{role}.Sanitize()
	// names is ordered by name, and older audit_log sorts before its
	// audit_log_YYYY_MM children; transfer in reverse so children go first.
	for i := len(names) - 1; i >= 0; i-- {
		statement := "ALTER TABLE " + pgx.Identifier{names[i]}.Sanitize() + " OWNER TO " + owner
		if _, err := tx.Exec(ctx, statement); err != nil {
			return fmt.Errorf("transfer audit log table %s to role %q: %w", names[i], role, err)
		}
	}
	return nil
}

// auditLogRelations returns the parent and direct child partitions ordered by
// name, or nil when the Audit Log table does not exist.
func auditLogRelations(ctx context.Context, q rowsQuerier) ([]string, error) {
	rows, err := q.Query(ctx, `
		SELECT c.relname
		FROM pg_class c
		WHERE c.oid = to_regclass($1)
		   OR c.oid IN (
		     SELECT i.inhrelid FROM pg_inherits i WHERE i.inhparent = to_regclass($1)
		   )
		ORDER BY c.relname`, auditLogTable)
	if err != nil {
		return nil, fmt.Errorf("list audit log tables: %w", err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("read audit log table name: %w", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list audit log tables: %w", err)
	}
	return names, nil
}
