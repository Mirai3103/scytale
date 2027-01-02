package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/logging"
	"github.com/Mirai3103/scytale/internal/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(now time.Time) *fakeClock {
	return &fakeClock{now: now.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now.UTC()
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// logEntries parses every JSON log line written to the buffer.
func logEntries(t *testing.T, output string) []map[string]any {
	t.Helper()
	var entries []map[string]any
	for _, line := range bytes.Split([]byte(output), []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal(line, &entry); err != nil {
			t.Fatalf("log line is not JSON: %v (%s)", err, line)
		}
		entries = append(entries, entry)
	}
	return entries
}

func openPool(t *testing.T, databaseURL string) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	pool, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		t.Fatalf("open test pool: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Fatalf("ping test database: %v", err)
	}
	return pool
}

func newService(pool *pgxpool.Pool, clock *fakeClock, retentionDays int, logs *lockedBuffer) *audit.Service {
	var logger *slog.Logger
	if logs != nil {
		logger = logging.New(logs, slog.LevelInfo)
	}
	return audit.New(pool, audit.Options{
		Logger:        logger,
		RetentionDays: retentionDays,
		Now:           clock.Now,
	})
}

func loginFailure(actor audit.Actor, target audit.Target, clientIP string) audit.UserLogin {
	return audit.UserLogin{
		Snapshot: audit.Snapshot{
			Outcome:   audit.OutcomeFailure,
			Scope:     audit.Scope{Kind: audit.ScopeInstance},
			Actor:     actor,
			Target:    target,
			ClientIP:  clientIP,
			UserAgent: "test-agent",
		},
	}
}

func logoutSuccess(t *testing.T) audit.UserLogout {
	t.Helper()
	return audit.UserLogout{
		Snapshot: audit.Snapshot{
			Outcome:    audit.OutcomeSuccess,
			Scope:      audit.Scope{Kind: audit.ScopeInstance},
			Actor:      audit.Actor{Kind: audit.ActorUser, ID: testUserID, Name: "ada@example.com"},
			Target:     audit.Target{ID: testUserID, Name: "ada@example.com"},
			RequestID:  "req-1",
			ClientIP:   "203.0.113.7",
			UserAgent:  "TestBrowser/1.0",
			Credential: audit.CredentialWebSession,
		},
	}
}

const (
	testUserID  = "0192f3a4-5b6c-7d8e-9f00-112233445566"
	testUserID2 = "0192f3a4-5b6c-7d8e-9f00-112233445577"
	testOrgID   = "0192f3a4-5b6c-7d8e-9f00-112233445588"
	testProjID  = "0192f3a4-5b6c-7d8e-9f00-112233445599"
)
