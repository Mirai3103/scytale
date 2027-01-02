package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	// tickInterval is how often the in-process timer runs Tick: it writes
	// failure summaries whose minute ended and maintains partitions under the
	// partition advisory lock. Tests call Tick directly instead of waiting.
	tickInterval = time.Minute
)

// insertEventSQL inserts one Audit Event into the partitioned parent, so
// PostgreSQL routes it to the month partition for occurred_at.
const insertEventSQL = `
INSERT INTO audit_log (
    id, occurred_at, event_type, outcome, scope, organization_id, project_id,
    request_id, actor_kind, actor_id, actor_name, target_id, target_name,
    environment_name, folder_path, client_ip, user_agent, credential_type,
    repeat_count, payload
) VALUES (
    $1::text::uuid, $2, $3, $4, $5, NULLIF($6::text, '')::uuid, NULLIF($7::text, '')::uuid,
    NULLIF($8::text, ''), $9, NULLIF($10::text, '')::uuid, NULLIF($11::text, ''), NULLIF($12::text, '')::uuid, NULLIF($13::text, ''),
    NULLIF($14::text, ''), NULLIF($15::text, ''), NULLIF($16::text, '')::inet, NULLIF($17::text, ''), NULLIF($18::text, ''),
    $19, $20::text::jsonb
)`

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
	if err := insertEvent(ctx, tx, event, s.now().UTC(), 1); err != nil {
		return fmt.Errorf("write audit event %s: %w", event.eventType(), err)
	}
	return nil
}

// WriteFailure records a failure event separately from any caller
// transaction. Identical failures (same Audit Actor, event type and target;
// for Unauthenticated also the same client IP) collapse per minute: the first
// occurrence is written immediately with repeat_count 1, later ones in the
// same minute only increment an in-memory per-replica count, and one summary
// with the total count is written when the minute ends (Tick, the next
// occurrence in a later minute, or Shutdown).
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

	var summary *pendingFailure
	s.mu.Lock()
	existing, ok := s.pending[key]
	switch {
	case !ok:
		s.pending[key] = &pendingFailure{key: key, event: event, bucket: bucket, count: 1}
	case !existing.bucket.Before(bucket):
		existing.count++
		s.mu.Unlock()
		return nil
	default:
		delete(s.pending, key)
		if existing.count > 1 {
			summary = existing
		}
		s.pending[key] = &pendingFailure{key: key, event: event, bucket: bucket, count: 1}
	}
	s.mu.Unlock()

	if summary != nil {
		s.writeSummary(ctx, summary, now)
	}
	if err := insertEvent(ctx, s.pool, event, now, 1); err != nil {
		s.logWriteError(ctx, event, err)
	}
	return nil
}

// Tick flushes failure summaries whose minute has ended and runs partition
// maintenance under the partition advisory lock. The timer calls Tick every
// tickInterval; tests call it directly with a fake clock. Summary write
// failures are logged and do not stop partition maintenance.
func (s *Service) Tick(ctx context.Context) error {
	now := s.now().UTC()
	s.flushPending(ctx, now, false)
	return s.maintainPartitions(ctx, now)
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

type pendingFailure struct {
	key    collapseKey
	event  Event
	bucket time.Time
	count  int
}

// collapseKey is the identity of an identical failure: event type, Audit
// Actor and target, plus the client IP when the actor is Unauthenticated.
type collapseKey struct {
	eventType  EventType
	actorKind  ActorKind
	actorID    string
	actorName  string
	targetID   string
	targetName string
	clientIP   string
}

func (k collapseKey) less(other collapseKey) bool {
	if k.eventType != other.eventType {
		return k.eventType < other.eventType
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
		eventType:  event.eventType(),
		actorKind:  snap.Actor.Kind,
		actorID:    snap.Actor.ID,
		actorName:  snap.Actor.Name,
		targetID:   snap.Target.ID,
		targetName: snap.Target.Name,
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

// flushPending removes pending buckets whose minute has ended (or every
// pending bucket when all is true) and writes one summary per bucket with
// repeat count >= 2. A bucket with count 1 already has its event written and
// needs no summary.
func (s *Service) flushPending(ctx context.Context, now time.Time, all bool) {
	current := now.Truncate(time.Minute)
	var summaries []*pendingFailure
	s.mu.Lock()
	for key, pending := range s.pending {
		if !all && !pending.bucket.Before(current) {
			continue
		}
		delete(s.pending, key)
		if pending.count > 1 {
			summaries = append(summaries, pending)
		}
	}
	s.mu.Unlock()
	sort.Slice(summaries, func(i, j int) bool { return summaries[i].key.less(summaries[j].key) })
	for _, pending := range summaries {
		s.writeSummary(ctx, pending, now)
	}
}

func (s *Service) writeSummary(ctx context.Context, pending *pendingFailure, now time.Time) {
	if err := insertEvent(ctx, s.pool, pending.event, now, pending.count); err != nil {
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

// insertEvent writes one row through q. The event is assumed validated and
// the ID is generated here as a UUIDv7 (ADR-0006). repeatCount is 1 for an
// ordinary event and the total collapsed count for a failure summary.
func insertEvent(ctx context.Context, q execer, event Event, occurredAt time.Time, repeatCount int) error {
	id, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("generate audit event identifier: %w", err)
	}
	payload, err := event.payload()
	if err != nil {
		return err
	}
	snap := event.snapshot()
	_, err = q.Exec(ctx, insertEventSQL,
		id.String(),
		occurredAt.UTC(),
		string(event.eventType()),
		string(snap.Outcome),
		string(snap.Scope.Kind),
		snap.Scope.OrganizationID,
		snap.Scope.ProjectID,
		snap.RequestID,
		string(snap.Actor.Kind),
		snap.Actor.ID,
		snap.Actor.Name,
		snap.Target.ID,
		snap.Target.Name,
		snap.Environment,
		snap.FolderPath,
		snap.ClientIP,
		snap.UserAgent,
		string(snap.Credential),
		repeatCount,
		string(payload),
	)
	if err != nil {
		return fmt.Errorf("insert audit event: %w", err)
	}
	return nil
}
