package identity_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func newUserID(t *testing.T) string {
	t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("NewV7: %v", err)
	}
	return id.String()
}

func TestUsersSchemaEnforcesNormalizedUniqueEmailsAndPasswordHashes(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	const validHash = "$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$aGFzaA"

	insert := func(email, name, hash string) error {
		_, err := pool.Exec(ctx, `
			INSERT INTO users (id, email, name, password_hash, is_instance_admin)
			VALUES ($1, $2, $3, $4, false)`, newUserID(t), email, name, hash)
		return err
	}
	if err := insert("ada@example.com", "Ada", validHash); err != nil {
		t.Fatalf("insert valid User error = %v", err)
	}

	rejections := []struct {
		name  string
		email string
		uname string
		hash  string
		code  string
	}{
		{name: "duplicate email", email: "ada@example.com", uname: "Another", hash: validHash, code: "23505"},
		{name: "uppercase email", email: "Grace@example.com", uname: "Grace", hash: validHash, code: "23514"},
		{name: "untrimmed email", email: " grace@example.com", uname: "Grace", hash: validHash, code: "23514"},
		{name: "email without at sign", email: "grace.example.com", uname: "Grace", hash: validHash, code: "23514"},
		{name: "email with two at signs", email: "a@b@example.com", uname: "Grace", hash: validHash, code: "23514"},
		{name: "empty name", email: "grace@example.com", uname: "", hash: validHash, code: "23514"},
		{name: "long name", email: "grace@example.com", uname: strings.Repeat("a", 65), hash: validHash, code: "23514"},
		{name: "spaces-only name", email: "grace@example.com", uname: "   ", hash: validHash, code: "23514"},
		{name: "tab in name", email: "grace@example.com", uname: "Grace\tHopper", hash: validHash, code: "23514"},
		{name: "newline in name", email: "grace@example.com", uname: "Grace\nHopper", hash: validHash, code: "23514"},
		{name: "DEL in name", email: "grace@example.com", uname: "Grace\x7fHopper", hash: validHash, code: "23514"},
		{name: "plaintext password", email: "grace@example.com", uname: "Grace", hash: "plaintext", code: "23514"},
		{name: "non-argon2id password", email: "grace@example.com", uname: "Grace", hash: "$bcrypt$whatever", code: "23514"},
	}
	for _, tc := range rejections {
		t.Run(tc.name, func(t *testing.T) {
			err := insert(tc.email, tc.uname, tc.hash)
			if err == nil {
				t.Fatal("insert succeeded, want a constraint rejection")
			}
			var sqlState interface{ SQLState() string }
			if !errors.As(err, &sqlState) || sqlState.SQLState() != tc.code {
				t.Fatalf("error = %v, want SQLSTATE %s", err, tc.code)
			}
		})
	}

	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&count); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if count != 1 {
		t.Errorf("users = %d, want only the valid row", count)
	}
}

func TestUserSessionsSchemaEnforcesTokenHashesTypesAndCascades(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	const validHash = "$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$aGFzaA"
	userID := newUserID(t)
	if _, err := pool.Exec(ctx, `
		INSERT INTO users (id, email, name, password_hash, is_instance_admin)
		VALUES ($1, 'ada@example.com', 'Ada', $2, false)`, userID, validHash); err != nil {
		t.Fatalf("insert User: %v", err)
	}
	tokenHash := strings.Repeat("a", 32)
	insertSession := func(user, token, clientType string, expiresBeforeCreated bool) error {
		createdAt := "2026-01-15T12:00:00Z"
		expiresAt := "2026-02-14T12:00:00Z"
		if expiresBeforeCreated {
			expiresAt = "2026-01-14T12:00:00Z"
		}
		_, err := pool.Exec(ctx, `
			INSERT INTO user_sessions (id, user_id, token_hash, client_type, created_at, last_seen_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $5, $6)`,
			newUserID(t), user, []byte(token), clientType, createdAt, expiresAt)
		return err
	}

	if err := insertSession(userID, tokenHash, "web", false); err != nil {
		t.Fatalf("insert valid web session: %v", err)
	}
	rejections := []struct {
		name        string
		user        string
		token       string
		clientType  string
		expiresPast bool
		code        string
	}{
		{name: "duplicate token hash", user: userID, token: tokenHash, clientType: "web", code: "23505"},
		{name: "short token hash", user: userID, token: "short", clientType: "web", code: "23514"},
		{name: "long token hash", user: userID, token: strings.Repeat("b", 33), clientType: "web", code: "23514"},
		{name: "unknown client type", user: userID, token: strings.Repeat("c", 32), clientType: "mobile", code: "23514"},
		{name: "expires before creation", user: userID, token: strings.Repeat("d", 32), clientType: "web", expiresPast: true, code: "23514"},
		{name: "unknown user", user: newUserID(t), token: strings.Repeat("e", 32), clientType: "web", code: "23503"},
	}
	for _, tc := range rejections {
		t.Run(tc.name, func(t *testing.T) {
			err := insertSession(tc.user, tc.token, tc.clientType, tc.expiresPast)
			if err == nil {
				t.Fatal("insert succeeded, want a constraint rejection")
			}
			var sqlState interface{ SQLState() string }
			if !errors.As(err, &sqlState) || sqlState.SQLState() != tc.code {
				t.Fatalf("error = %v, want SQLSTATE %s", err, tc.code)
			}
		})
	}

	if _, err := pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID); err != nil {
		t.Fatalf("delete User: %v", err)
	}
	var sessions int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM user_sessions`).Scan(&sessions); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if sessions != 0 {
		t.Errorf("sessions = %d after deleting the User, want 0 (ON DELETE CASCADE)", sessions)
	}
}

func TestUserSessionsSchemaHasActivityAndCleanupIndexes(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	rows, err := pool.Query(ctx, `
		SELECT indexname
		FROM pg_indexes
		WHERE schemaname = current_schema() AND tablename = 'user_sessions'`)
	if err != nil {
		t.Fatalf("list user_sessions indexes: %v", err)
	}
	defer rows.Close()
	got := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("read index name: %v", err)
		}
		got[name] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("list user_sessions indexes: %v", err)
	}
	for _, want := range []string{
		"user_sessions_user_id_idx",
		"user_sessions_expires_at_idx",
		"user_sessions_client_type_last_seen_at_idx",
	} {
		if !got[want] {
			t.Errorf("missing index %s; indexes = %v", want, got)
		}
	}
}
