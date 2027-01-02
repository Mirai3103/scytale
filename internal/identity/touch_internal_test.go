package identity

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/identity/internal/db"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/Mirai3103/scytale/internal/testdb"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
)

// TestTouchUserSessionOnlyMovesLastSeenForward exercises the monotonic guard
// directly: a stale concurrent request with an older threshold must not move
// last_seen_at backwards after a newer request already wrote a later value.
func TestTouchUserSessionOnlyMovesLastSeenForward(t *testing.T) {
	ctx := context.Background()
	pool, err := postgres.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatalf("open pool: %v", err)
	}
	t.Cleanup(pool.Close)

	userID, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("NewV7() for User: %v", err)
	}
	sessionID, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("NewV7() for User Session: %v", err)
	}
	const validHash = "$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$aGFzaA"
	if _, err := pool.Exec(ctx, `
		INSERT INTO users (id, email, name, password_hash, is_instance_admin)
		VALUES ($1, 'ada@example.com', 'Ada', $2, false)`, userID, validHash); err != nil {
		t.Fatalf("insert User: %v", err)
	}
	t0 := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(5 * time.Minute)
	t2 := t0.Add(10 * time.Minute)
	tokenHash := bytes.Repeat([]byte{0x01}, 32)
	if _, err := pool.Exec(ctx, `
		INSERT INTO user_sessions (id, user_id, token_hash, client_type, created_at, last_seen_at, expires_at)
		VALUES ($1, $2, $3, 'web', $4, $4, $5)`,
		sessionID, userID, tokenHash, t0, t0.Add(30*24*time.Hour)); err != nil {
		t.Fatalf("insert User Session: %v", err)
	}

	queries := db.New(pool)
	id := pgtype.UUID{Bytes: sessionID, Valid: true}
	touch := func(at, threshold time.Time) int64 {
		t.Helper()
		rows, err := queries.TouchUserSession(ctx, db.TouchUserSessionParams{
			ID:         id,
			LastSeenAt: pgtype.Timestamptz{Time: at, Valid: true},
			Threshold:  pgtype.Timestamptz{Time: threshold, Valid: true},
		})
		if err != nil {
			t.Fatalf("TouchUserSession() error = %v", err)
		}
		return rows
	}
	lastSeen := func() time.Time {
		t.Helper()
		var at time.Time
		if err := pool.QueryRow(ctx, `SELECT last_seen_at FROM user_sessions WHERE id = $1`, sessionID).Scan(&at); err != nil {
			t.Fatalf("read last_seen_at: %v", err)
		}
		return at
	}

	if rows := touch(t1, t0); rows != 1 {
		t.Fatalf("first TouchUserSession rows = %d, want 1", rows)
	}
	if got := lastSeen(); !got.Equal(t1) {
		t.Fatalf("last_seen_at = %v, want %v", got, t1)
	}
	// A stale request that read the row before the first update still carries
	// the old threshold t0; it must not write t0 back over t1.
	if rows := touch(t0, t0); rows != 0 {
		t.Errorf("stale TouchUserSession rows = %d, want 0", rows)
	}
	if got := lastSeen(); !got.Equal(t1) {
		t.Errorf("last_seen_at after stale touch = %v, want %v", got, t1)
	}
	if rows := touch(t2, t1); rows != 1 {
		t.Errorf("forward TouchUserSession rows = %d, want 1", rows)
	}
	if got := lastSeen(); !got.Equal(t2) {
		t.Errorf("last_seen_at = %v, want %v", got, t2)
	}
}
