package audit_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/audit/auditest"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/Mirai3103/scytale/internal/testleak"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func setupService(t *testing.T, now time.Time, retentionDays int) (*audit.Service, *pgxpool.Pool, *fakeClock, *lockedBuffer) {
	t.Helper()
	pool := openPool(t, testdb.URL(t))
	clock := newFakeClock(now)
	logs := &lockedBuffer{}
	svc := newService(pool, clock, retentionDays, logs)
	if err := svc.EnsurePartitions(context.Background()); err != nil {
		t.Fatalf("EnsurePartitions() error = %v", err)
	}
	return svc, pool, clock, logs
}

func requireRowCount(t *testing.T, pool *pgxpool.Pool, want int) []testaudit.Row {
	t.Helper()
	rows := testaudit.Rows(t, pool)
	if len(rows) != want {
		t.Fatalf("audit rows = %d, want %d: %+v", len(rows), want, rows)
	}
	return rows
}

func TestWriteChangeCommitsAndRollsBackWithCallerTransaction(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	svc, pool, clock, _ := setupService(t, start, 365)

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := svc.WriteChange(ctx, tx, logoutSuccess(t)); err != nil {
		t.Fatalf("WriteChange() error = %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	requireRowCount(t, pool, 0)

	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := svc.WriteChange(ctx, tx, logoutSuccess(t)); err != nil {
		t.Fatalf("WriteChange() error = %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	rows := requireRowCount(t, pool, 1)
	row := rows[0]
	if _, err := uuid.Parse(row.ID); err != nil || len(row.ID) != 36 {
		t.Errorf("ID = %q, want a UUID", row.ID)
	}
	if !row.OccurredAt.Equal(clock.Now()) {
		t.Errorf("OccurredAt = %v, want %v", row.OccurredAt, clock.Now())
	}
	if row.EventType != string(audit.TypeUserLogout) || row.Outcome != "success" || row.Scope != "instance" {
		t.Errorf("type/outcome/scope = %s/%s/%s", row.EventType, row.Outcome, row.Scope)
	}
	if row.OrganizationID != "" || row.ProjectID != "" {
		t.Errorf("instance scope IDs = %q/%q, want empty", row.OrganizationID, row.ProjectID)
	}
	if row.RequestID != "req-1" {
		t.Errorf("RequestID = %q, want req-1", row.RequestID)
	}
	if row.ActorKind != "user" || row.ActorID != testUserID || row.ActorName != "ada@example.com" {
		t.Errorf("actor = %s/%s/%s", row.ActorKind, row.ActorID, row.ActorName)
	}
	if row.TargetID != testUserID || row.TargetName != "ada@example.com" {
		t.Errorf("target = %q/%q", row.TargetID, row.TargetName)
	}
	if row.EnvironmentName != "" || row.FolderPath != "" {
		t.Errorf("environment/folder = %q/%q, want empty for an instance event", row.EnvironmentName, row.FolderPath)
	}
	if row.ClientIP != "203.0.113.7" || row.UserAgent != "TestBrowser/1.0" || row.CredentialType != "web_session" {
		t.Errorf("request snapshot = ip %q ua %q credential %q", row.ClientIP, row.UserAgent, row.CredentialType)
	}
	if row.RepeatCount != 1 || row.Payload != "{}" {
		t.Errorf("repeat_count/payload = %d/%s, want 1/{}", row.RepeatCount, row.Payload)
	}
	if row.Partition != "audit_log_2026_01" {
		t.Errorf("partition = %q, want audit_log_2026_01", row.Partition)
	}
}

func TestWriteChangeFailedInsertAbortsCallerTransaction(t *testing.T) {
	ctx := context.Background()
	svc, pool, _, _ := setupService(t, time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC), 365)
	auditest.ForceInsertFailure(t, pool)

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE instance SET initialized_at = now()`); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("change inside transaction: %v", err)
	}
	if err := svc.WriteChange(ctx, tx, logoutSuccess(t)); err == nil {
		t.Fatal("WriteChange() error = nil with the audit insert forced to fail")
	}
	if err := tx.Commit(ctx); err == nil {
		t.Error("commit succeeded although the audit insert failed; the change must roll back")
	}
	_ = tx.Rollback(ctx)

	var initializedIsNull bool
	if err := pool.QueryRow(ctx, `SELECT initialized_at IS NULL FROM instance`).Scan(&initializedIsNull); err != nil {
		t.Fatalf("read instance state: %v", err)
	}
	if !initializedIsNull {
		t.Error("the caller's change committed despite the failed audit insert")
	}
	requireRowCount(t, pool, 0)
}

func TestWriteFailureLogsJSONWithoutSecretsWhenWriteFails(t *testing.T) {
	ctx := context.Background()
	svc, pool, _, logs := setupService(t, time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC), 365)
	auditest.ForceInsertFailure(t, pool)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)

	event := loginFailure(audit.Actor{Kind: audit.ActorUnauthenticated}, audit.Target{Name: markers.Key}, "203.0.113.9")
	event.UserAgent = markers.Token
	if err := svc.WriteFailure(ctx, event); err != nil {
		t.Fatalf("WriteFailure() error = %v, want nil (write failure goes to logs)", err)
	}
	entries := logEntries(t, logs.String())
	found := false
	for _, entry := range entries {
		if entry["msg"] != "audit event write failed" {
			continue
		}
		found = true
		if entry["event_type"] != string(audit.TypeUserLogin) || entry["outcome"] != "failure" {
			t.Errorf("log entry = %v, want event_type user.login and outcome failure", entry)
		}
		if errText, _ := entry["error"].(string); errText == "" {
			t.Errorf("log entry = %v, want a non-empty error", entry)
		}
	}
	if !found {
		t.Fatalf("logs = %s, want a JSON audit event write failed entry", logs.String())
	}
	checker.Check(t, "audit write failure logs", logs.String())
	requireRowCount(t, pool, 0)
}

func TestFailuresCollapsePerMinute(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2026, 1, 10, 10, 0, 10, 0, time.UTC)
	svc, pool, clock, _ := setupService(t, start, 365)
	unauthenticated := audit.Actor{Kind: audit.ActorUnauthenticated}
	unknown := audit.Target{Name: audit.TargetUnknownAccount}
	writeFailure := func(event audit.Event) {
		t.Helper()
		if err := svc.WriteFailure(ctx, event); err != nil {
			t.Fatalf("WriteFailure() error = %v", err)
		}
	}

	writeFailure(loginFailure(unauthenticated, unknown, "198.51.100.1"))
	rows := requireRowCount(t, pool, 1)
	if rows[0].RepeatCount != 1 || !rows[0].OccurredAt.Equal(clock.Now()) {
		t.Fatalf("first failure = repeat %d at %v, want immediate repeat 1 at %v", rows[0].RepeatCount, rows[0].OccurredAt, clock.Now())
	}

	// Identical failures in the same minute are counted, not written again.
	clock.Advance(15 * time.Second)
	writeFailure(loginFailure(unauthenticated, unknown, "198.51.100.1"))
	writeFailure(loginFailure(unauthenticated, unknown, "198.51.100.1"))
	requireRowCount(t, pool, 1)

	// For Unauthenticated actors the client IP is part of the identity.
	writeFailure(loginFailure(unauthenticated, unknown, "198.51.100.2"))
	requireRowCount(t, pool, 2)

	// A different target is not identical.
	writeFailure(loginFailure(unauthenticated, audit.Target{Name: "other account"}, "198.51.100.1"))
	requireRowCount(t, pool, 3)

	// For an authenticated actor the client IP is not part of the identity.
	userActor := audit.Actor{Kind: audit.ActorUser, ID: testUserID, Name: "ada@example.com"}
	passwordFailure := func(actor audit.Actor, ip string) audit.UserPasswordChanged {
		return audit.UserPasswordChanged{Snapshot: audit.Snapshot{
			Outcome:    audit.OutcomeFailure,
			Scope:      audit.Scope{Kind: audit.ScopeInstance},
			Actor:      actor,
			Target:     audit.Target{ID: actor.ID, Name: actor.Name},
			ClientIP:   ip,
			Credential: audit.CredentialWebSession,
		}}
	}
	writeFailure(passwordFailure(userActor, "198.51.100.10"))
	requireRowCount(t, pool, 4)
	clock.Advance(5 * time.Second)
	writeFailure(passwordFailure(userActor, "198.51.100.11"))
	requireRowCount(t, pool, 4)

	// A different Audit Actor is not identical.
	otherUser := audit.Actor{Kind: audit.ActorUser, ID: testUserID2, Name: "grace@example.com"}
	writeFailure(passwordFailure(otherUser, "198.51.100.10"))
	requireRowCount(t, pool, 5)

	// Successful actions are never collapsed.
	for range 2 {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		if err := svc.WriteChange(ctx, tx, logoutSuccess(t)); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("WriteChange() error = %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit: %v", err)
		}
	}
	requireRowCount(t, pool, 7)

	// When the minute ends, one summary per collapsed set carries the count.
	clock.Set(time.Date(2026, 1, 10, 10, 1, 5, 0, time.UTC))
	if err := svc.Tick(ctx); err != nil {
		t.Fatalf("Tick() error = %v", err)
	}
	rows = testaudit.Rows(t, pool)
	var summaries []testaudit.Row
	for _, row := range rows {
		if row.RepeatCount > 1 {
			summaries = append(summaries, row)
		}
	}
	if len(summaries) != 2 {
		t.Fatalf("summaries = %d, want 2 (rows: %+v)", len(summaries), rows)
	}
	byType := make(map[string]testaudit.Row, len(summaries))
	for _, summary := range summaries {
		byType[summary.EventType] = summary
	}
	loginSummary, ok := byType[string(audit.TypeUserLogin)]
	if !ok {
		t.Fatalf("no user.login summary in %+v", summaries)
	}
	if loginSummary.RepeatCount != 3 || loginSummary.Outcome != "failure" ||
		loginSummary.ActorKind != "unauthenticated" || loginSummary.TargetName != audit.TargetUnknownAccount ||
		loginSummary.ClientIP != "198.51.100.1" {
		t.Errorf("login summary = %+v, want repeat 3 for the unauthenticated target from 198.51.100.1", loginSummary)
	}
	if !loginSummary.OccurredAt.Equal(clock.Now()) {
		t.Errorf("login summary occurred_at = %v, want %v", loginSummary.OccurredAt, clock.Now())
	}
	passwordSummary, ok := byType[string(audit.TypeUserPasswordChanged)]
	if !ok {
		t.Fatalf("no user.password_changed summary in %+v", summaries)
	}
	if passwordSummary.RepeatCount != 2 || passwordSummary.ActorID != testUserID {
		t.Errorf("password summary = %+v, want repeat 2 for the first user actor", passwordSummary)
	}
	// The authenticated summary is for the first actor only: the second actor's
	// single occurrence has no summary.
	if passwordSummary.ActorName != "ada@example.com" {
		t.Errorf("password summary actor name = %q, want ada@example.com", passwordSummary.ActorName)
	}
}

func TestFailureInNextMinuteFlushesPreviousSummaryImmediately(t *testing.T) {
	ctx := context.Background()
	svc, pool, clock, _ := setupService(t, time.Date(2026, 1, 10, 10, 0, 10, 0, time.UTC), 365)
	unknown := audit.Actor{Kind: audit.ActorUnauthenticated}
	target := audit.Target{Name: audit.TargetUnknownAccount}
	failure := loginFailure(unknown, target, "198.51.100.1")

	if err := svc.WriteFailure(ctx, failure); err != nil {
		t.Fatalf("WriteFailure() error = %v", err)
	}
	clock.Advance(10 * time.Second)
	if err := svc.WriteFailure(ctx, failure); err != nil {
		t.Fatalf("WriteFailure() error = %v", err)
	}
	requireRowCount(t, pool, 1)

	clock.Set(time.Date(2026, 1, 10, 10, 2, 0, 0, time.UTC))
	if err := svc.WriteFailure(ctx, failure); err != nil {
		t.Fatalf("WriteFailure() error = %v", err)
	}
	rows := requireRowCount(t, pool, 3)
	var summary, immediate testaudit.Row
	for _, row := range rows {
		if row.RepeatCount == 2 {
			summary = row
		} else if row.RepeatCount == 1 && row.OccurredAt.Equal(clock.Now()) {
			immediate = row
		}
	}
	if summary.ID == "" || summary.OccurredAt.Equal(rows[0].OccurredAt) {
		t.Errorf("previous minute summary = %+v, want written with the new failure", summary)
	}
	if immediate.ID == "" {
		t.Errorf("no immediate first event in the new minute: %+v", rows)
	}
	// Tick in the same minute adds nothing.
	if err := svc.Tick(ctx); err != nil {
		t.Fatalf("Tick() error = %v", err)
	}
	requireRowCount(t, pool, 3)
}

func TestShutdownFlushesPendingCountsAndStopsTimer(t *testing.T) {
	ctx := context.Background()
	svc, pool, _, _ := setupService(t, time.Date(2026, 1, 10, 10, 0, 10, 0, time.UTC), 365)
	svc.Start()
	unknown := audit.Actor{Kind: audit.ActorUnauthenticated}
	target := audit.Target{Name: audit.TargetUnknownAccount}
	for range 2 {
		if err := svc.WriteFailure(ctx, loginFailure(unknown, target, "198.51.100.1")); err != nil {
			t.Fatalf("WriteFailure() error = %v", err)
		}
	}
	requireRowCount(t, pool, 1)

	svc.Shutdown(ctx)
	rows := requireRowCount(t, pool, 2)
	var summary testaudit.Row
	for _, row := range rows {
		if row.RepeatCount == 2 {
			summary = row
		}
	}
	if summary.ID == "" || summary.EventType != string(audit.TypeUserLogin) {
		t.Fatalf("shutdown rows = %+v, want a summary with repeat count 2", rows)
	}
	// A second shutdown is harmless and writes nothing more.
	svc.Shutdown(ctx)
	requireRowCount(t, pool, 2)
}

func TestFailureCountsArePerReplica(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t, testdb.URL(t))
	clock := newFakeClock(time.Date(2026, 1, 10, 10, 0, 10, 0, time.UTC))
	svcA := newService(pool, clock, 365, nil)
	svcB := newService(pool, clock, 365, nil)
	for _, svc := range []*audit.Service{svcA, svcB} {
		if err := svc.EnsurePartitions(ctx); err != nil {
			t.Fatalf("EnsurePartitions() error = %v", err)
		}
	}
	unknown := audit.Actor{Kind: audit.ActorUnauthenticated}
	target := audit.Target{Name: audit.TargetUnknownAccount}
	failure := loginFailure(unknown, target, "198.51.100.1")
	for range 2 {
		if err := svcA.WriteFailure(ctx, failure); err != nil {
			t.Fatalf("replica A WriteFailure() error = %v", err)
		}
		if err := svcB.WriteFailure(ctx, failure); err != nil {
			t.Fatalf("replica B WriteFailure() error = %v", err)
		}
	}
	rows := requireRowCount(t, pool, 2)
	for _, row := range rows {
		if row.RepeatCount != 1 {
			t.Errorf("immediate row repeat_count = %d, want 1 per replica", row.RepeatCount)
		}
	}
	svcA.Shutdown(ctx)
	requireRowCount(t, pool, 3)
	svcB.Shutdown(ctx)
	rows = requireRowCount(t, pool, 4)
	summaries := 0
	for _, row := range rows {
		if row.RepeatCount == 2 {
			summaries++
		} else if row.RepeatCount != 1 {
			t.Errorf("row repeat_count = %d, want 1 or 2", row.RepeatCount)
		}
	}
	if summaries != 2 {
		t.Errorf("summaries = %d, want one count-2 summary per replica", summaries)
	}
}

func TestWriteAPIClassifiesOutcomesAndRejectsInvalidEvents(t *testing.T) {
	ctx := context.Background()
	svc, pool, _, logs := setupService(t, time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC), 365)

	failure := loginFailure(audit.Actor{Kind: audit.ActorUnauthenticated}, audit.Target{Name: audit.TargetUnknownAccount}, "203.0.113.9")
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	err = svc.WriteChange(ctx, tx, failure)
	if !errors.Is(err, audit.ErrInvalidEvent) {
		t.Errorf("WriteChange(failure event) error = %v, want ErrInvalidEvent", err)
	}
	_ = tx.Rollback(ctx)

	if err := svc.WriteFailure(ctx, logoutSuccess(t)); !errors.Is(err, audit.ErrInvalidEvent) {
		t.Errorf("WriteFailure(success event) error = %v, want ErrInvalidEvent", err)
	}
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := svc.WriteChange(ctx, tx, nil); !errors.Is(err, audit.ErrInvalidEvent) {
		t.Errorf("WriteChange(nil) error = %v, want ErrInvalidEvent", err)
	}
	_ = tx.Rollback(ctx)
	if err := svc.WriteFailure(ctx, nil); !errors.Is(err, audit.ErrInvalidEvent) {
		t.Errorf("WriteFailure(nil) error = %v, want ErrInvalidEvent", err)
	}
	if strings.Contains(logs.String(), "not-an-ip") {
		t.Errorf("invalid event values leaked into logs: %s", logs.String())
	}
	requireRowCount(t, pool, 0)
}

func TestLeakMarkersCoverAuditRows(t *testing.T) {
	ctx := context.Background()
	svc, pool, _, _ := setupService(t, time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC), 365)
	markers := testleak.NewMarkers(t)
	checker := testleak.NewChecker(markers)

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
	testaudit.CheckLeaks(t, checker, testaudit.Rows(t, pool))

	// A marker written into an event field is detected by the same checker.
	marked := audit.UserLogin{Snapshot: audit.Snapshot{
		Outcome:    audit.OutcomeSuccess,
		Scope:      audit.Scope{Kind: audit.ScopeInstance},
		Actor:      audit.Actor{Kind: audit.ActorUser, ID: testUserID, Name: "ada@example.com"},
		Target:     audit.Target{ID: testUserID, Name: markers.Password},
		Credential: audit.CredentialWebSession,
		UserAgent:  markers.Token,
	}}
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := svc.WriteChange(ctx, tx, marked); err != nil {
		t.Fatalf("WriteChange(marked) error = %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	hit := ""
	for _, row := range testaudit.Rows(t, pool) {
		for _, text := range row.Texts() {
			if found := checker.Find(text); found != "" {
				hit = found
				break
			}
		}
		if hit != "" {
			break
		}
	}
	if hit == "" {
		t.Fatal("a planted marker written into an Audit Event row was not detected")
	}
}
