package identity_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/identity"
	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/Mirai3103/scytale/internal/testaudit"
	"github.com/Mirai3103/scytale/internal/testleak"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/argon2"
)

type testClock struct {
	now time.Time
}

func (c *testClock) Now() time.Time {
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.now = c.now.Add(d)
}

func newClock() *testClock {
	return &testClock{now: time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)}
}

const (
	sessionIdleTTL = 7 * 24 * time.Hour
	sessionMaxTTL  = 30 * 24 * time.Hour
)

func newSessionService(t *testing.T, pool *pgxpool.Pool, clock *testClock, idle, max time.Duration) (*identity.Service, *audit.Service) {
	t.Helper()
	auditService := audit.New(pool, audit.Options{Now: clock.Now})
	service := identity.New(pool, identity.Options{
		Audit:             auditService,
		Tenancy:           tenancy.New(pool, tenancy.Options{Audit: auditService}),
		Now:               clock.Now,
		WebSessionIdleTTL: idle,
		WebSessionMaxTTL:  max,
	})
	return service, auditService
}

func bootstrapTestUser(t *testing.T, ctx context.Context, service *identity.Service, email, password string) identity.BootstrapResult {
	t.Helper()
	result, err := service.Bootstrap(ctx, identity.BootstrapInput{
		Name:             "Ada Lovelace",
		Email:            email,
		Password:         redact.New(password),
		OrganizationName: "Acme Corp",
		Actor:            audit.Actor{Kind: audit.ActorServerOperator},
	})
	if err != nil {
		t.Fatalf("Bootstrap() error = %v", err)
	}
	return result
}

func rowsOfType(t *testing.T, pool *pgxpool.Pool, eventType string) []testaudit.Row {
	t.Helper()
	var rows []testaudit.Row
	for _, row := range testaudit.Rows(t, pool) {
		if row.EventType == eventType {
			rows = append(rows, row)
		}
	}
	return rows
}

func decodeSessionToken(t *testing.T, token string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatalf("session token is not unpadded base64url: %v", err)
	}
	return raw
}

func TestLoginCreatesAWebSessionAndWritesTheLoginAuditEvent(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	service, _ := newSessionService(t, pool, clock, sessionIdleTTL, sessionMaxTTL)
	markers := testleak.NewMarkers(t)
	bootstrapped := bootstrapTestUser(t, ctx, service, "  Ada@Example.COM  ", markers.Password)

	result, err := service.Login(ctx, identity.LoginInput{
		Email:    "  ADA@example.com  ",
		Password: redact.New(markers.Password),
		RequestInfo: identity.RequestInfo{
			RequestID: "req-login-1",
			ClientIP:  "203.0.113.7",
			UserAgent: "test-agent/1.0",
		},
	})
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	rawToken := decodeSessionToken(t, result.Token.Reveal())
	if len(rawToken) != 32 {
		t.Fatalf("decoded session token length = %d, want 32 random bytes", len(rawToken))
	}
	if result.MaxAge != int(sessionMaxTTL/time.Second) {
		t.Errorf("MaxAge = %d, want %d", result.MaxAge, int(sessionMaxTTL/time.Second))
	}
	if !result.ExpiresAt.Equal(clock.Now().Add(sessionMaxTTL)) {
		t.Errorf("ExpiresAt = %v, want %v", result.ExpiresAt, clock.Now().Add(sessionMaxTTL))
	}
	if result.User.ID != bootstrapped.UserID || result.User.Email != "ada@example.com" || result.User.Name != "Ada Lovelace" || !result.User.IsInstanceAdmin {
		t.Errorf("User = %+v, want the bootstrapped Instance Admin", result.User)
	}

	var tokenHash []byte
	var clientType string
	var createdAt, lastSeenAt, expiresAt time.Time
	if err := pool.QueryRow(ctx, `
		SELECT token_hash, client_type, created_at, last_seen_at, expires_at
		FROM user_sessions`).Scan(&tokenHash, &clientType, &createdAt, &lastSeenAt, &expiresAt); err != nil {
		t.Fatalf("read created session: %v", err)
	}
	wantHash := sha256.Sum256(rawToken)
	if !bytes.Equal(tokenHash, wantHash[:]) {
		t.Error("stored token_hash is not the SHA-256 of the 32 random token bytes")
	}
	if bytes.Contains(tokenHash, []byte(result.Token.Reveal())) {
		t.Error("stored token_hash contains the raw token")
	}
	if clientType != "web" {
		t.Errorf("client_type = %q, want web", clientType)
	}
	if !createdAt.Equal(clock.Now()) || !lastSeenAt.Equal(clock.Now()) {
		t.Errorf("created_at/last_seen_at = %v/%v, want %v", createdAt, lastSeenAt, clock.Now())
	}
	if !expiresAt.Equal(clock.Now().Add(sessionMaxTTL)) {
		t.Errorf("expires_at = %v, want %v", expiresAt, clock.Now().Add(sessionMaxTTL))
	}

	logins := rowsOfType(t, pool, string(audit.TypeUserLogin))
	if len(logins) != 1 {
		t.Fatalf("user.login rows = %d, want 1", len(logins))
	}
	row := logins[0]
	if row.Outcome != "success" || row.Scope != "instance" || row.ActorKind != "user" ||
		row.ActorID != bootstrapped.UserID || row.ActorName != "ada@example.com" ||
		row.CredentialType != "web_session" || row.RequestID != "req-login-1" ||
		row.ClientIP != "203.0.113.7" || row.UserAgent != "test-agent/1.0" {
		t.Errorf("login audit row = %+v, want a successful web-session login event", row)
	}
	checker := testleak.NewChecker(markers)
	testaudit.CheckLeaks(t, checker, testaudit.Rows(t, pool))
	if strings.Contains(result.Token.Reveal(), markers.Password) {
		t.Error("session token unexpectedly contains the password marker")
	}
}

func TestLoginReturnsTheSameErrorForUnknownEmailAndWrongPassword(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	service, _ := newSessionService(t, pool, clock, sessionIdleTTL, sessionMaxTTL)
	markers := testleak.NewMarkers(t)
	bootstrapped := bootstrapTestUser(t, ctx, service, "ada@example.com", "the real bootstrap password")

	unknownEmail := "nobody-" + markers.Token + "@example.com"
	_, unknownErr := service.Login(ctx, identity.LoginInput{
		Email:       unknownEmail,
		Password:    redact.New(markers.Password),
		RequestInfo: identity.RequestInfo{ClientIP: "203.0.113.10"},
	})
	_, wrongErr := service.Login(ctx, identity.LoginInput{
		Email:       "  ADA@EXAMPLE.com ",
		Password:    redact.New(markers.Password),
		RequestInfo: identity.RequestInfo{ClientIP: "203.0.113.11"},
	})
	if !errors.Is(unknownErr, identity.ErrInvalidCredentials) {
		t.Fatalf("unknown email error = %v, want ErrInvalidCredentials", unknownErr)
	}
	if !errors.Is(wrongErr, identity.ErrInvalidCredentials) {
		t.Fatalf("wrong password error = %v, want ErrInvalidCredentials", wrongErr)
	}
	if unknownErr.Error() != wrongErr.Error() {
		t.Errorf("credential failures differ: unknown %q, wrong %q", unknownErr, wrongErr)
	}

	var sessions int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM user_sessions`).Scan(&sessions); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if sessions != 0 {
		t.Errorf("sessions = %d after failed logins, want 0", sessions)
	}

	failures := rowsOfType(t, pool, string(audit.TypeUserLogin))
	if len(failures) != 2 {
		t.Fatalf("user.login failure rows = %d, want 2", len(failures))
	}
	byTarget := make(map[string]testaudit.Row, len(failures))
	for _, row := range failures {
		byTarget[row.TargetName] = row
		if row.Outcome != "failure" || row.ActorKind != "unauthenticated" || row.CredentialType != "" {
			t.Errorf("failure row = %+v, want an unauthenticated failure", row)
		}
	}
	unknownRow, ok := byTarget[audit.TargetUnknownAccount]
	if !ok {
		t.Fatalf("no failed login row targets %q", audit.TargetUnknownAccount)
	}
	if unknownRow.TargetID != "" {
		t.Errorf("unknown account row TargetID = %q, want empty", unknownRow.TargetID)
	}
	knownRow, ok := byTarget["ada@example.com"]
	if !ok {
		t.Fatal("no failed login row targets the known User")
	}
	if knownRow.TargetID != bootstrapped.UserID {
		t.Errorf("known User failure TargetID = %q, want %q", knownRow.TargetID, bootstrapped.UserID)
	}

	checker := testleak.NewChecker(markers)
	testaudit.CheckLeaks(t, checker, testaudit.Rows(t, pool))
	for _, row := range failures {
		for _, text := range row.Texts() {
			if strings.Contains(strings.ToLower(text), strings.ToLower(unknownEmail)) {
				t.Errorf("audit row contains the unknown typed email: %s", text)
			}
		}
	}
}

func lowCostPHC(password string) string {
	salt := bytes.Repeat([]byte{0x07}, 16)
	key := argon2.IDKey([]byte(password), salt, 1, 32*1024, 1, 32)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		19, 32*1024, 1, 1,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
}

func TestLoginRehashesWhenParametersIncreased(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	service, _ := newSessionService(t, pool, clock, sessionIdleTTL, sessionMaxTTL)
	const password = "the real bootstrap password"
	result := bootstrapTestUser(t, ctx, service, "ada@example.com", password)

	low := lowCostPHC(password)
	if _, err := pool.Exec(ctx, `UPDATE users SET password_hash = $2 WHERE id = $1`, result.UserID, low); err != nil {
		t.Fatalf("install low-cost hash: %v", err)
	}
	if _, err := service.Login(ctx, identity.LoginInput{Email: "ada@example.com", Password: redact.New(password)}); err != nil {
		t.Fatalf("Login() error = %v", err)
	}

	var updated string
	if err := pool.QueryRow(ctx, `SELECT password_hash FROM users WHERE id = $1`, result.UserID).Scan(&updated); err != nil {
		t.Fatalf("read updated hash: %v", err)
	}
	if updated == low {
		t.Fatal("password_hash was not rehashed on login with increased parameters")
	}
	parts := strings.Split(updated, "$")
	if len(parts) != 6 || parts[3] != fmt.Sprintf("m=%d,t=%d,p=%d", 64*1024, 2, 1) {
		t.Fatalf("updated hash parameters = %q, want the current Argon2id parameters", updated)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		t.Fatalf("decode updated salt: %v", err)
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		t.Fatalf("decode updated key: %v", err)
	}
	if len(key) != 32 || !bytes.Equal(argon2.IDKey([]byte(password), salt, 2, 64*1024, 1, 32), key) {
		t.Error("rehashed password does not verify the original password")
	}
}

func TestLoginResultFormattingRedactsToken(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	service, _ := newSessionService(t, pool, clock, sessionIdleTTL, sessionMaxTTL)
	bootstrapTestUser(t, ctx, service, "ada@example.com", "the real bootstrap password")
	result, err := service.Login(ctx, identity.LoginInput{
		Email:    "ada@example.com",
		Password: redact.New("the real bootstrap password"),
	})
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	rawToken := result.Token.Reveal()
	if rawToken == "" {
		t.Fatal("Login() returned an empty token")
	}
	var logBuffer bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuffer, nil))
	logger.Info("login result", slog.Any("result", result))
	formatted := map[string]string{
		"%v":   fmt.Sprintf("%v", result),
		"%+v":  fmt.Sprintf("%+v", result),
		"%#v":  fmt.Sprintf("%#v", result),
		"json": mustMarshalJSON(t, result),
		"slog": logBuffer.String(),
	}
	for name, text := range formatted {
		if strings.Contains(text, rawToken) {
			t.Errorf("%s formatting leaked the session token: %s", name, text)
		}
		if !strings.Contains(text, redact.Redacted) {
			t.Errorf("%s formatting = %q, want %s", name, text, redact.Redacted)
		}
	}
}

func mustMarshalJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	return string(data)
}

func TestSessionAuthenticateEnforcesIdleAndAbsoluteExpiry(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	service, _ := newSessionService(t, pool, clock, sessionIdleTTL, sessionMaxTTL)
	bootstrapTestUser(t, ctx, service, "ada@example.com", "the real bootstrap password")

	login := func() string {
		t.Helper()
		result, err := service.Login(ctx, identity.LoginInput{Email: "ada@example.com", Password: redact.New("the real bootstrap password")})
		if err != nil {
			t.Fatalf("Login() error = %v", err)
		}
		return result.Token.Reveal()
	}

	t.Run("idle expiry", func(t *testing.T) {
		token := login()
		clock.Advance(sessionIdleTTL - time.Second)
		if _, err := service.Authenticate(ctx, token); err != nil {
			t.Fatalf("Authenticate() before idle expiry error = %v", err)
		}
		// The authenticate above refreshed last_seen_at, so the idle window
		// restarts from the new time.
		clock.Advance(sessionIdleTTL - time.Second)
		if _, err := service.Authenticate(ctx, token); err != nil {
			t.Fatalf("Authenticate() after refreshed idle window error = %v", err)
		}
		clock.Advance(sessionIdleTTL + time.Second)
		if _, err := service.Authenticate(ctx, token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("Authenticate() after idle expiry error = %v, want ErrSessionInvalid", err)
		}
	})

	t.Run("absolute expiry", func(t *testing.T) {
		clock.now = time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)
		token := login()
		for _, days := range []int{6, 12, 18, 24, 29} {
			clock.now = time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC).AddDate(0, 0, days)
			if _, err := service.Authenticate(ctx, token); err != nil {
				t.Fatalf("Authenticate() on day %d error = %v", days, err)
			}
		}
		clock.now = time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC).Add(sessionMaxTTL)
		if _, err := service.Authenticate(ctx, token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("Authenticate() at absolute expiry error = %v, want ErrSessionInvalid", err)
		}
	})
}

func TestSessionLastSeenIsWrittenAtMostEveryFiveMinutes(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	service, _ := newSessionService(t, pool, clock, sessionIdleTTL, sessionMaxTTL)
	bootstrapTestUser(t, ctx, service, "ada@example.com", "the real bootstrap password")
	result, err := service.Login(ctx, identity.LoginInput{Email: "ada@example.com", Password: redact.New("the real bootstrap password")})
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	lastSeen := func() time.Time {
		t.Helper()
		var at time.Time
		if err := pool.QueryRow(ctx, `SELECT last_seen_at FROM user_sessions`).Scan(&at); err != nil {
			t.Fatalf("read last_seen_at: %v", err)
		}
		return at
	}
	start := clock.Now()
	expectUnchanged := func(advance time.Duration) {
		t.Helper()
		clock.Advance(advance)
		if _, err := service.Authenticate(ctx, result.Token.Reveal()); err != nil {
			t.Fatalf("Authenticate() error = %v", err)
		}
		if got := lastSeen(); !got.Equal(start) {
			t.Errorf("last_seen_at = %v after %v, want %v (not written yet)", got, advance, start)
		}
	}
	expectUnchanged(4 * time.Minute)
	expectUnchanged(59 * time.Second)
	clock.Advance(time.Second) // exactly 5 minutes since the last write
	if _, err := service.Authenticate(ctx, result.Token.Reveal()); err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	fiveMinutes := start.Add(5 * time.Minute)
	if got := lastSeen(); !got.Equal(fiveMinutes) {
		t.Fatalf("last_seen_at = %v after 5 minutes, want %v", got, fiveMinutes)
	}
	clock.Advance(4 * time.Minute)
	if _, err := service.Authenticate(ctx, result.Token.Reveal()); err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	if got := lastSeen(); !got.Equal(fiveMinutes) {
		t.Errorf("last_seen_at = %v, want it unchanged until another 5 minutes pass", got)
	}
}

func TestCleanupExpiredSessionsDeletesExpiredRowsOnly(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	service, _ := newSessionService(t, pool, clock, sessionIdleTTL, sessionMaxTTL)
	bootstrapped := bootstrapTestUser(t, ctx, service, "ada@example.com", "the real bootstrap password")
	login := func() string {
		t.Helper()
		result, err := service.Login(ctx, identity.LoginInput{Email: "ada@example.com", Password: redact.New("the real bootstrap password")})
		if err != nil {
			t.Fatalf("Login() error = %v", err)
		}
		return result.Token.Reveal()
	}
	base := clock.Now()
	absoluteExpired := login()
	clock.now = base.Add(25 * 24 * time.Hour)
	stillActive := login()

	// A CLI session whose last_seen_at is older than the web idle TTL but
	// whose absolute expiry is still in the future must stay until expiry.
	cliID, err := uuid.NewV7()
	if err != nil {
		t.Fatalf("NewV7() error = %v", err)
	}
	cliTokenHash := sha256.Sum256([]byte("cli-session-token"))
	if _, err := pool.Exec(ctx, `
		INSERT INTO user_sessions (id, user_id, token_hash, client_type, created_at, last_seen_at, expires_at)
		VALUES ($1, $2, $3, 'cli', $4, $4, $5)`,
		cliID, bootstrapped.UserID, cliTokenHash[:], base, base.Add(60*24*time.Hour)); err != nil {
		t.Fatalf("insert CLI session: %v", err)
	}

	clock.now = base.Add(31 * 24 * time.Hour)
	deleted, err := service.CleanupExpiredSessions(ctx)
	if err != nil {
		t.Fatalf("CleanupExpiredSessions() error = %v", err)
	}
	if deleted != 1 {
		t.Fatalf("CleanupExpiredSessions() deleted %d sessions, want 1 (the absolute-expired web session)", deleted)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM user_sessions`).Scan(&count); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if count != 2 {
		t.Fatalf("sessions after cleanup = %d, want the active web and CLI sessions", count)
	}
	var cliCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM user_sessions WHERE id = $1`, cliID).Scan(&cliCount); err != nil {
		t.Fatalf("count CLI session: %v", err)
	}
	if cliCount != 1 {
		t.Error("active CLI session with old last_seen_at was deleted by the web idle TTL")
	}
	if _, err := service.Authenticate(ctx, stillActive); err != nil {
		t.Fatalf("still-active session was deleted: %v", err)
	}
	if _, err := service.Authenticate(ctx, absoluteExpired); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Errorf("absolute-expired session error = %v, want ErrSessionInvalid", err)
	}

	// Now the remaining web session expires by idle time, while the CLI
	// session is still within its absolute lifetime.
	clock.now = base.Add(31*24*time.Hour + 7*24*time.Hour + time.Second)
	if _, err := service.Authenticate(ctx, stillActive); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Fatalf("idle-expired session error = %v, want ErrSessionInvalid", err)
	}
	deleted, err = service.CleanupExpiredSessions(ctx)
	if err != nil {
		t.Fatalf("second CleanupExpiredSessions() error = %v", err)
	}
	if deleted != 1 {
		t.Errorf("second cleanup deleted %d sessions, want 1 (the idle web session)", deleted)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM user_sessions WHERE id = $1`, cliID).Scan(&cliCount); err != nil {
		t.Fatalf("count CLI session: %v", err)
	}
	if cliCount != 1 {
		t.Error("CLI session was deleted before its absolute expiry")
	}

	// Past its absolute expiry the CLI session is deleted too.
	clock.now = base.Add(61 * 24 * time.Hour)
	deleted, err = service.CleanupExpiredSessions(ctx)
	if err != nil {
		t.Fatalf("third CleanupExpiredSessions() error = %v", err)
	}
	if deleted != 1 {
		t.Errorf("third cleanup deleted %d sessions, want 1 (the expired CLI session)", deleted)
	}
}

func TestSessionRefreshIntervalIsCappedForShortIdleTTL(t *testing.T) {
	cases := []struct {
		name  string
		idle  time.Duration
		every time.Duration
	}{
		{name: "minimum configured idle TTL", idle: 10 * time.Minute, every: 4 * time.Minute},
		{name: "idle below config minimum exercises the refresh cap", idle: 5*time.Minute + time.Second, every: 2 * time.Minute},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			pool := openPool(t)
			clock := newClock()
			service, _ := newSessionService(t, pool, clock, tc.idle, sessionMaxTTL)
			bootstrapTestUser(t, ctx, service, "ada@example.com", "the real bootstrap password")
			result, err := service.Login(ctx, identity.LoginInput{
				Email:    "ada@example.com",
				Password: redact.New("the real bootstrap password"),
			})
			if err != nil {
				t.Fatalf("Login() error = %v", err)
			}
			// Repeated activity keeps the session alive longer than the idle
			// TTL. In the short-TTL case this only works because last_seen_at
			// refreshes at half the idle TTL (2m30.5s) instead of every five
			// minutes, which would miss the six-minute check.
			for i := range 8 {
				clock.Advance(tc.every)
				if _, err := service.Authenticate(ctx, result.Token.Reveal()); err != nil {
					t.Fatalf("Authenticate() after %d activity checks error = %v", i+1, err)
				}
			}
		})
	}
}

func TestLoginCapsMaxAgeForHugeMaxTTL(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	hugeTTL := 200 * 365 * 24 * time.Hour
	service, _ := newSessionService(t, pool, clock, sessionIdleTTL, hugeTTL)
	bootstrapTestUser(t, ctx, service, "ada@example.com", "the real bootstrap password")
	result, err := service.Login(ctx, identity.LoginInput{
		Email:    "ada@example.com",
		Password: redact.New("the real bootstrap password"),
	})
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if result.MaxAge != math.MaxInt32 {
		t.Errorf("MaxAge = %d, want math.MaxInt32 = %d", result.MaxAge, math.MaxInt32)
	}
	if !result.ExpiresAt.Equal(clock.Now().Add(hugeTTL)) {
		t.Errorf("ExpiresAt = %v, want %v", result.ExpiresAt, clock.Now().Add(hugeTTL))
	}
}

func TestLoginClampsSubSecondMaxTTL(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	service, _ := newSessionService(t, pool, clock, sessionIdleTTL, 500*time.Millisecond)
	bootstrapTestUser(t, ctx, service, "ada@example.com", "the real bootstrap password")
	result, err := service.Login(ctx, identity.LoginInput{
		Email:    "ada@example.com",
		Password: redact.New("the real bootstrap password"),
	})
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if result.MaxAge < 1 {
		t.Errorf("MaxAge = %d, want at least 1 so the cookie carries Max-Age", result.MaxAge)
	}
	if !result.ExpiresAt.Equal(clock.Now().Add(time.Second)) {
		t.Errorf("ExpiresAt = %v, want %v", result.ExpiresAt, clock.Now().Add(time.Second))
	}
}

func TestLogoutDeletesTheSessionAndWritesTheLogoutAuditEvent(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	service, _ := newSessionService(t, pool, clock, sessionIdleTTL, sessionMaxTTL)
	bootstrapped := bootstrapTestUser(t, ctx, service, "ada@example.com", "the real bootstrap password")
	result, err := service.Login(ctx, identity.LoginInput{Email: "ada@example.com", Password: redact.New("the real bootstrap password")})
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	session, err := service.Authenticate(ctx, result.Token.Reveal())
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	if session.ID == "" || session.User.ID != bootstrapped.UserID {
		t.Fatalf("Authenticate() session = %+v, want the logged-in User and session ID", session)
	}
	if err := service.Logout(ctx, identity.LogoutInput{
		Session: session,
		RequestInfo: identity.RequestInfo{
			RequestID: "req-logout-1",
			ClientIP:  "203.0.113.9",
			UserAgent: "test-agent/1.0",
		},
	}); err != nil {
		t.Fatalf("Logout() error = %v", err)
	}
	if _, err := service.Authenticate(ctx, result.Token.Reveal()); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Errorf("Authenticate() after logout error = %v, want ErrSessionInvalid", err)
	}
	logouts := rowsOfType(t, pool, string(audit.TypeUserLogout))
	if len(logouts) != 1 {
		t.Fatalf("user.logout rows = %d, want 1", len(logouts))
	}
	row := logouts[0]
	if row.Outcome != "success" || row.Scope != "instance" || row.ActorKind != "user" ||
		row.ActorID != bootstrapped.UserID || row.ActorName != "ada@example.com" ||
		row.CredentialType != "web_session" || row.RequestID != "req-logout-1" || row.ClientIP != "203.0.113.9" {
		t.Errorf("logout audit row = %+v, want a successful web-session logout event", row)
	}

	if err := service.Logout(ctx, identity.LogoutInput{Session: session}); !errors.Is(err, identity.ErrSessionInvalid) {
		t.Errorf("second Logout() error = %v, want ErrSessionInvalid", err)
	}
}

func TestAuthenticateRejectsMissingMalformedAndUnknownTokens(t *testing.T) {
	ctx := context.Background()
	pool := openPool(t)
	clock := newClock()
	service, _ := newSessionService(t, pool, clock, sessionIdleTTL, sessionMaxTTL)
	randomToken := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))
	cases := []struct {
		name  string
		token string
	}{
		{"empty", ""},
		{"not base64", "not-a-token!"},
		{"too short", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 31))},
		{"too long", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 33))},
		{"unknown token", randomToken},
		{"padded", base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := service.Authenticate(ctx, tc.token); !errors.Is(err, identity.ErrSessionInvalid) {
				t.Fatalf("Authenticate() error = %v, want ErrSessionInvalid", err)
			}
		})
	}
}
