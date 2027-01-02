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
