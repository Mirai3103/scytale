// Package testaudit is the one shared test helper that reads Audit Event rows
// directly from PostgreSQL. Audit Events have no read API until milestone 6,
// so this helper is the only test code that bypasses a seam to read them
// (#35 Test setup). It also scans rows with the shared leak-marker checker.
package testaudit

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/testleak"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Row is one Audit Event row of the partitioned audit_log parent. NULL
// columns come back as empty strings so leak checks can scan every field.
type Row struct {
	ID              string
	OccurredAt      time.Time
	EventType       string
	Outcome         string
	Scope           string
	OrganizationID  string
	ProjectID       string
	RequestID       string
	ActorKind       string
	ActorID         string
	ActorName       string
	TargetID        string
	TargetName      string
	EnvironmentName string
	FolderPath      string
	ClientIP        string
	UserAgent       string
	CredentialType  string
	RepeatCount     int
	// CollapsedMinute is the start of the collapsed UTC minute for a failure
	// summary row, nil for an immediate row.
	CollapsedMinute *time.Time
	Payload         string
	// Partition is the child table the row lives in (tableoid), for example
	// audit_log_2026_01.
	Partition string
}

// Texts returns every textual field of the row for leak-marker scanning,
// including the JSON payload.
func (r Row) Texts() []string {
	return []string{
		r.ID,
		r.OccurredAt.UTC().Format(time.RFC3339Nano),
		r.EventType,
		r.Outcome,
		r.Scope,
		r.OrganizationID,
		r.ProjectID,
		r.RequestID,
		r.ActorKind,
		r.ActorID,
		r.ActorName,
		r.TargetID,
		r.TargetName,
		r.EnvironmentName,
		r.FolderPath,
		r.ClientIP,
		r.UserAgent,
		r.CredentialType,
		r.RepeatCountString(),
		r.CollapsedMinuteText(),
		r.Payload,
		r.Partition,
	}
}

// RepeatCountString formats RepeatCount for leak-marker scanning.
func (r Row) RepeatCountString() string {
	return strconv.Itoa(r.RepeatCount)
}

// CollapsedMinuteText formats CollapsedMinute for leak-marker scanning.
func (r Row) CollapsedMinuteText() string {
	if r.CollapsedMinute == nil {
		return ""
	}
	return r.CollapsedMinute.UTC().Format(time.RFC3339Nano)
}

// Rows reads every Audit Event row across all partitions in occurred_at and
// id order.
func Rows(t *testing.T, pool *pgxpool.Pool) []Row {
	t.Helper()
	rows, err := pool.Query(context.Background(), `
		SELECT id::text, occurred_at, event_type, outcome, scope,
		       COALESCE(organization_id::text, ''), COALESCE(project_id::text, ''),
		       COALESCE(request_id, ''), actor_kind, COALESCE(actor_id::text, ''),
		       COALESCE(actor_name, ''), COALESCE(target_id::text, ''),
		       COALESCE(target_name, ''), COALESCE(environment_name, ''),
		       COALESCE(folder_path, ''), COALESCE(host(client_ip), ''),
		       COALESCE(user_agent, ''), COALESCE(credential_type, ''),
		       repeat_count, collapsed_minute, payload::text, tableoid::regclass::text
		FROM audit_log
		ORDER BY occurred_at, id`)
	if err != nil {
		t.Fatalf("read audit events: %v", err)
	}
	defer rows.Close()
	var result []Row
	for rows.Next() {
		var row Row
		if err := rows.Scan(
			&row.ID, &row.OccurredAt, &row.EventType, &row.Outcome, &row.Scope,
			&row.OrganizationID, &row.ProjectID,
			&row.RequestID, &row.ActorKind, &row.ActorID,
			&row.ActorName, &row.TargetID,
			&row.TargetName, &row.EnvironmentName,
			&row.FolderPath, &row.ClientIP,
			&row.UserAgent, &row.CredentialType,
			&row.RepeatCount, &row.CollapsedMinute, &row.Payload, &row.Partition,
		); err != nil {
			t.Fatalf("scan audit event: %v", err)
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read audit events: %v", err)
	}
	return result
}

// CheckLeaks fails t when any Audit Event row contains a planted leak marker.
func CheckLeaks(t *testing.T, checker *testleak.Checker, rows []Row) {
	t.Helper()
	for _, row := range rows {
		checker.CheckAll(t, "audit event "+row.EventType, row.Texts()...)
	}
}
