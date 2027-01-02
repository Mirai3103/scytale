package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"time"

	auditdb "github.com/Mirai3103/scytale/internal/audit/internal/db"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	// tickInterval is how often the in-process timer runs Tick: it writes
	// failure summaries whose minute ended and maintains partitions under the
	// partition advisory lock. Tests call Tick directly instead of waiting.
	tickInterval = time.Minute
	// summaryWriteTimeout bounds a summary write triggered opportunistically
	// (a later-minute failure or a timer tick) so a cancelled or slow caller
	// context cannot lose or hang the summary.
	summaryWriteTimeout = 5 * time.Second
)

// WriteChange records an audited change inside the caller's transaction. The
// event must be a catalog success event; failure events go through
// WriteFailure. The insert and the change commit or roll back together: a
// failed insert aborts tx and is returned to the caller, which must not retry
// the change without the event (ADR-0008 fails closed).
func (s *Service) WriteChange(ctx context.Context, tx pgx.Tx, event Event) error {
	if err := Validate(event); err != nil {
		return err
	}
	if event.snapshot().Outcome != OutcomeSuccess {
		return fmt.Errorf("%w: %s: WriteChange requires a success event", ErrInvalidEvent, event.eventType())
	}
	if tx == nil {
		return errors.New("audit: WriteChange requires a transaction")
	}
	if err := insertEvent(ctx, tx, event, s.now().UTC(), 1, nil); err != nil {
		return fmt.Errorf("write audit event %s: %w", event.eventType(), err)
	}
	return nil
}

// WriteFailure records a failure event separately from any caller
// transaction. Identical failures collapse per minute: same event type and
// event-specific discriminator, scope, environment, Folder path, Audit Actor
// and target, plus the client IP when the actor is Unauthenticated. The first
// occurrence of a minute is written immediately with repeat_count 1 and
// collapsed_minute NULL; later occurrences in the same minute only increment
// an in-memory per-replica count. When the minute ends (Tick, the next
// occurrence in a later minute, or Shutdown) one summary row is written with
// collapsed_minute = that minute and repeat_count = the repeats beyond the
// first. If the immediate row could not be written (a transient database
// failure), the occurrence stays pending and the summary covers every
// occurrence in that minute.
//
// A database write failure is logged as JSON through the service logger and
// never fails the caller or panics. WriteFailure returns an error only for an
// event that does not match the catalog (a programming error); the error text
// never includes event field values.
func (s *Service) WriteFailure(ctx context.Context, event Event) error {
	if err := Validate(event); err != nil {
		return err
	}
	if event.snapshot().Outcome != OutcomeFailure {
		return fmt.Errorf("%w: %s: WriteFailure requires a failure event", ErrInvalidEvent, event.eventType())
	}
	now := s.now().UTC()
	bucket := now.Truncate(time.Minute)
	key := collapseKeyOf(event)

	var summary, created *pendingFailure
	s.mu.Lock()
	existing, ok := s.pending[key]
	switch {
	case !ok:
		created = s.beginBucketLocked(key, event, bucket)
	case !existing.bucket.Before(bucket):
		// Same minute (or the clock moved slightly backwards): count it in
		// the bucket already held in memory.
		existing.count++
	default:
		// A later minute: retire the previous bucket and start a fresh one in
		// the same critical section, so concurrent writers for this key
		// cannot create two buckets for the new minute. The retired bucket's
		// summary (if it needs one) is written after s.mu is released; if its
		// immediate insert is still in flight, the completion path writes it.
		delete(s.pending, key)
		existing.retired = true
		if s.summaryNeededLocked(existing) {
			summary = existing
		}
		created = s.beginBucketLocked(key, event, bucket)
	}
	s.mu.Unlock()

	// Database writes happen outside s.mu so a stalled write for one key
	// never blocks other keys, Tick or Shutdown.
	if summary != nil {
		flushCtx, cancel := summaryContext(ctx)
		s.writeSummary(flushCtx, summary)
		cancel()
	}
	if created != nil {
		err := insertEvent(ctx, s.pool, created.event, now, 1, nil)
		s.finishImmediate(ctx, created, err)
	}
	return nil
}

// Tick flushes failure summaries whose minute has ended, runs partition
// maintenance under the partition advisory lock and then any extra
// Maintenance hook (for example expired User Session cleanup). The timer calls
// Tick every tickInterval; tests call it directly with a fake clock. Summary
// write failures are logged and do not stop partition maintenance.
func (s *Service) Tick(ctx context.Context) error {
	now := s.now().UTC()
	flushCtx, cancel := summaryContext(ctx)
	s.flushPending(flushCtx, now, false)
	cancel()
	err := s.maintainPartitions(ctx, now)
	if s.maintenance != nil {
		if maintenanceErr := s.maintenance(ctx); maintenanceErr != nil {
			err = errors.Join(err, fmt.Errorf("maintenance: %w", maintenanceErr))
		}
	}
	return err
}

// Start launches the in-process timer. It is safe to call on a Service that
// is already started.
func (s *Service) Start() {
	s.timerMu.Lock()
	defer s.timerMu.Unlock()
	if s.started {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.cancel = cancel
	s.done = done
	s.started = true
	go s.runTimer(ctx, done)
}

// Shutdown stops the timer, waits for an in-flight tick to stop, and writes
// every pending failure summary (the counts held in replica memory) using ctx
// as the bound. Write errors are logged.
func (s *Service) Shutdown(ctx context.Context) {
	s.stopTimer()
	s.flushPending(ctx, s.now().UTC(), true)
}

func (s *Service) runTimer(ctx context.Context, done chan struct{}) {
	defer close(done)
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.Tick(ctx); err != nil && ctx.Err() == nil {
				s.logger.ErrorContext(ctx, "audit timer tick failed", slog.String("error", err.Error()))
			}
		}
	}
}

func (s *Service) stopTimer() {
	s.timerMu.Lock()
	if !s.started {
		s.timerMu.Unlock()
		return
	}
	cancel := s.cancel
	done := s.done
	s.cancel = nil
	s.done = nil
	s.started = false
	s.timerMu.Unlock()
	cancel()
	<-done
}

// pendingFailure is the in-memory bucket for one collapse key's current UTC
// minute. count, written, inserting and retired are protected by Service.mu.
// Once a bucket is retired and no insert is in flight they never change again,
// so a retired bucket's summary can be written without Service.mu.
type pendingFailure struct {
	key     collapseKey
	event   Event
	bucket  time.Time
	count   int32
	written bool
	// inserting is true while the bucket's immediate row is being written to
	// PostgreSQL outside Service.mu.
	inserting bool
	// retired is true once the bucket has been removed from Service.pending by
	// a rollover, Tick or Shutdown; no new occurrences are counted in it.
	retired bool
}

// collapseKey is the identity of an identical failure: event type and its
// event-specific discriminator, scope, environment, Folder path, Audit Actor
// and target, plus the client IP when the actor is Unauthenticated.
type collapseKey struct {
	eventType   EventType
	eventPart   string
	scopeKind   ScopeKind
	orgID       string
	projectID   string
	environment string
	folderPath  string
	actorKind   ActorKind
	actorID     string
	actorName   string
	targetID    string
	targetName  string
	clientIP    string
}

func (k collapseKey) less(other collapseKey) bool {
	if k.eventType != other.eventType {
		return k.eventType < other.eventType
	}
	if k.eventPart != other.eventPart {
		return k.eventPart < other.eventPart
	}
	if k.scopeKind != other.scopeKind {
		return k.scopeKind < other.scopeKind
	}
	if k.orgID != other.orgID {
		return k.orgID < other.orgID
	}
	if k.projectID != other.projectID {
		return k.projectID < other.projectID
	}
	if k.environment != other.environment {
		return k.environment < other.environment
	}
	if k.folderPath != other.folderPath {
		return k.folderPath < other.folderPath
	}
	if k.actorKind != other.actorKind {
		return k.actorKind < other.actorKind
	}
	if k.actorID != other.actorID {
		return k.actorID < other.actorID
	}
	if k.actorName != other.actorName {
		return k.actorName < other.actorName
	}
	if k.targetID != other.targetID {
		return k.targetID < other.targetID
	}
	if k.targetName != other.targetName {
		return k.targetName < other.targetName
	}
	return k.clientIP < other.clientIP
}

func collapseKeyOf(event Event) collapseKey {
	snap := event.snapshot()
	key := collapseKey{
		eventType:   event.eventType(),
		eventPart:   event.collapsePart(),
		scopeKind:   snap.Scope.Kind,
		orgID:       snap.Scope.OrganizationID,
		projectID:   snap.Scope.ProjectID,
		environment: snap.Environment,
		folderPath:  snap.FolderPath,
		actorKind:   snap.Actor.Kind,
		actorID:     snap.Actor.ID,
		actorName:   snap.Actor.Name,
		targetID:    snap.Target.ID,
		targetName:  snap.Target.Name,
	}
	if snap.Actor.Kind == ActorUnauthenticated {
		key.clientIP = normalizeIP(snap.ClientIP)
	}
	return key
}

func normalizeIP(raw string) string {
	if raw == "" {
		return ""
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return raw
	}
	return addr.String()
}

// summaryContext returns a bounded context that is not cancelled with the
// caller's context: a summary popped by a later failure must still be written
// when the request context that triggered the pop is cancelled.
func summaryContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), summaryWriteTimeout)
}

// beginBucketLocked creates the bucket for the first failure of a minute and
// marks its immediate insert as in flight. The caller writes the row after
// releasing s.mu and reports the outcome through finishImmediate. The caller's
// mutex must be held.
func (s *Service) beginBucketLocked(key collapseKey, event Event, bucket time.Time) *pendingFailure {
	pending := &pendingFailure{key: key, event: event, bucket: bucket, count: 1, inserting: true}
	s.pending[key] = pending
	return pending
}

// finishImmediate records the outcome of a bucket's immediate insert, which
// ran without s.mu. If the insert failed the occurrence stays counted in the
// bucket (written stays false) so a later flush covers it. If the bucket was
// retired while the insert was in flight (rollover, Tick or Shutdown), this
// completion writes its summary.
func (s *Service) finishImmediate(ctx context.Context, pending *pendingFailure, err error) {
	if err != nil {
		s.logWriteError(ctx, pending.event, err)
	}
	s.mu.Lock()
	pending.inserting = false
	if err == nil {
		pending.written = true
	}
	summary := pending.retired && s.summaryNeededLocked(pending)
	s.mu.Unlock()
	if summary {
		flushCtx, cancel := summaryContext(ctx)
		s.writeSummary(flushCtx, pending)
		cancel()
	}
}

// summaryNeededLocked reports whether a retired bucket that has no insert in
// flight needs a summary row: a written immediate row needs one only when
// there were repeats beyond it; a failed immediate row needs one when it has
// any occurrence to cover. A bucket whose immediate insert is still in flight
// is left to finishImmediate. The caller's mutex must be held.
func (s *Service) summaryNeededLocked(pending *pendingFailure) bool {
	if pending.inserting {
		return false
	}
	if pending.written {
		return pending.count > 1
	}
	return pending.count > 0
}

// flushPending removes pending buckets whose minute has ended (or every
// pending bucket when all is true) and writes one summary per bucket that
// still needs one. A bucket whose immediate row was written and that has no
// repeat occurrences needs no summary.
func (s *Service) flushPending(ctx context.Context, now time.Time, all bool) {
	current := now.Truncate(time.Minute)
	var summaries []*pendingFailure
	s.mu.Lock()
	for key, pending := range s.pending {
		if !all && !pending.bucket.Before(current) {
			continue
		}
		delete(s.pending, key)
		pending.retired = true
		if s.summaryNeededLocked(pending) {
			summaries = append(summaries, pending)
		}
	}
	s.mu.Unlock()
	sort.Slice(summaries, func(i, j int) bool { return summaries[i].key.less(summaries[j].key) })
	for _, pending := range summaries {
		s.writeSummary(ctx, pending)
	}
}

// writeSummary writes one summary row for a pending failure minute. A bucket
// whose immediate row was written summarizes the repeats beyond the first
// (repeat_count = count - 1); a bucket whose immediate row could not be
// written summarizes every occurrence (repeat_count = count). The summary's
// occurred_at and collapsed_minute are the start of the collapsed minute, so
// it lands in the same month partition as the failures and stops the collapse
// row from being counted as a new occurrence.
func (s *Service) writeSummary(ctx context.Context, pending *pendingFailure) {
	// pending is retired with no insert in flight, so count and written are
	// final.
	repeatCount := pending.count
	if pending.written {
		repeatCount = pending.count - 1
	}
	if repeatCount <= 0 {
		// A single occurrence already written as its immediate row has no
		// repeats to summarize.
		return
	}
	if err := insertEvent(ctx, s.pool, pending.event, pending.bucket, repeatCount, &pending.bucket); err != nil {
		s.logWriteError(ctx, pending.event, err)
	}
}

func (s *Service) logWriteError(ctx context.Context, event Event, err error) {
	snap := event.snapshot()
	s.logger.ErrorContext(ctx, "audit event write failed",
		slog.String("event_type", string(event.eventType())),
		slog.String("outcome", string(snap.Outcome)),
		slog.String("error", err.Error()),
	)
}

// insertEvent writes one row through q using the sqlc-generated query. The
// event is assumed validated and the ID is generated here as a UUIDv7
// (ADR-0006). repeatCount is the number of occurrences this row represents;
// collapsedMinute is nil for an immediate row and the start of the collapsed
// UTC minute for a summary row.
func insertEvent(ctx context.Context, q auditdb.DBTX, event Event, occurredAt time.Time, repeatCount int32, collapsedMinute *time.Time) error {
	id, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("generate audit event identifier: %w", err)
	}
	payload, err := event.payload()
	if err != nil {
		return err
	}
	snap := event.snapshot()
	params := auditdb.InsertAuditEventParams{
		ID:              pgtype.UUID{Bytes: id, Valid: true},
		OccurredAt:      pgtype.Timestamptz{Time: occurredAt.UTC(), Valid: true},
		EventType:       string(event.eventType()),
		Outcome:         string(snap.Outcome),
		Scope:           string(snap.Scope.Kind),
		OrganizationID:  uuidValue(snap.Scope.OrganizationID),
		ProjectID:       uuidValue(snap.Scope.ProjectID),
		RequestID:       textValue(snap.RequestID),
		ActorKind:       string(snap.Actor.Kind),
		ActorID:         uuidValue(snap.Actor.ID),
		ActorName:       textValue(snap.Actor.Name),
		TargetID:        uuidValue(snap.Target.ID),
		TargetName:      textValue(snap.Target.Name),
		EnvironmentName: textValue(snap.Environment),
		FolderPath:      textValue(snap.FolderPath),
		ClientIp:        ipValue(snap.ClientIP),
		UserAgent:       textValue(snap.UserAgent),
		CredentialType:  textValue(string(snap.Credential)),
		RepeatCount:     repeatCount,
		CollapsedMinute: timestamptzValue(collapsedMinute),
		Payload:         payload,
	}
	if err := auditdb.New(q).InsertAuditEvent(ctx, params); err != nil {
		return fmt.Errorf("insert audit event: %w", err)
	}
	return nil
}

func uuidValue(raw string) pgtype.UUID {
	if raw == "" {
		return pgtype.UUID{}
	}
	parsed, err := uuid.Parse(raw)
	if err != nil {
		return pgtype.UUID{}
	}
	return pgtype.UUID{Bytes: parsed, Valid: true}
}

func textValue(raw string) pgtype.Text {
	if raw == "" {
		return pgtype.Text{}
	}
	return pgtype.Text{String: raw, Valid: true}
}

func ipValue(raw string) *netip.Addr {
	if raw == "" {
		return nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return nil
	}
	return &addr
}

func timestamptzValue(value *time.Time) pgtype.Timestamptz {
	if value == nil {
		return pgtype.Timestamptz{}
	}
	return pgtype.Timestamptz{Time: value.UTC(), Valid: true}
}
