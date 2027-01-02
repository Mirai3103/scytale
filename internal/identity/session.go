package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/identity/internal/db"
	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	sessionTokenBytes        = 32
	lastSeenWriteInterval    = 5 * time.Minute
	defaultWebSessionIdleTTL = 7 * 24 * time.Hour
	defaultWebSessionMaxTTL  = 30 * 24 * time.Hour
)

// Credential errors. Every credential failure returns ErrInvalidCredentials so
// a caller cannot tell an unknown email from a wrong password. Neither error
// carries submitted values.
var (
	// ErrInvalidCredentials reports a failed email/password sign-in.
	ErrInvalidCredentials = errors.New("invalid credentials")
	// ErrSessionInvalid reports a missing, malformed, expired or revoked
	// User Session token.
	ErrSessionInvalid = errors.New("session is invalid or expired")
)

// RequestInfo is the request metadata recorded on the Audit Events a sign-in
// or sign-out produces.
type RequestInfo struct {
	RequestID string
	ClientIP  string
	UserAgent string
}

// User is the signed-in User as exposed by "who am I" and login.
type User struct {
	ID              string
	Name            string
	Email           string
	IsInstanceAdmin bool
}

// Session is an authenticated web User Session.
type Session struct {
	ID   string
	User User
}

// LoginInput is one email/password sign-in attempt. Password is redacted so
// formatting or logging the input never reveals it.
type LoginInput struct {
	Email    string
	Password redact.Value
	RequestInfo
}

// LoginResult carries the new session token for the cookie. Token is redacted
// so formatting or logging the result never reveals it, and it is never
// serialized into a response body.
type LoginResult struct {
	Token     redact.Value
	ExpiresAt time.Time
	// MaxAge is the token's lifetime in whole seconds for the cookie Max-Age.
	MaxAge int
	User   User
}

// LogoutInput ends the current User Session.
type LogoutInput struct {
	Session Session
	RequestInfo
}

// Login verifies email and password and starts a web User Session. Email is
// matched regardless of case and surrounding spaces. Every credential failure
// returns ErrInvalidCredentials; an unknown email runs a dummy Argon2id
// verification so timing does not reveal whether the account exists, and its
// failure Audit Event records "unknown account" instead of the typed text.
//
// A successful login writes the session row, any password rehash and the
// user.login Audit Event in one transaction: if the Audit Event cannot be
// written the session is not created and the password hash is not changed.
func (s *Service) Login(ctx context.Context, in LoginInput) (LoginResult, error) {
	if s.audit == nil {
		return LoginResult{}, errors.New("identity: login requires an audit service")
	}
	now := s.now().UTC()
	request := in.RequestInfo
	failure := func(target audit.Target) audit.UserLogin {
		return audit.UserLogin{Snapshot: audit.Snapshot{
			Outcome:   audit.OutcomeFailure,
			Scope:     audit.Scope{Kind: audit.ScopeInstance},
			Actor:     audit.Actor{Kind: audit.ActorUnauthenticated},
			Target:    target,
			RequestID: request.RequestID,
			ClientIP:  request.ClientIP,
			UserAgent: request.UserAgent,
		}}
	}
	rejectUnknown := func() (LoginResult, error) {
		// Run the same derivation as a real verification so an unknown
		// email does not answer noticeably faster than a known one.
		_, _, _ = verifyPassword(dummyPasswordHash, in.Password.Reveal())
		_ = s.audit.WriteFailure(ctx, failure(audit.Target{Name: audit.TargetUnknownAccount}))
		return LoginResult{}, ErrInvalidCredentials
	}

	email, err := NormalizeEmail(in.Email)
	if err != nil {
		return rejectUnknown()
	}
	user, err := s.queries.GetUserByEmail(ctx, email)
	if errors.Is(err, pgx.ErrNoRows) {
		return rejectUnknown()
	}
	if err != nil {
		return LoginResult{}, fmt.Errorf("read User for login: %w", err)
	}

	ok, needsRehash, verifyErr := verifyPassword(user.PasswordHash, in.Password.Reveal())
	if verifyErr != nil || !ok {
		_ = s.audit.WriteFailure(ctx, failure(audit.Target{ID: uuidString(user.ID), Name: user.Email}))
		return LoginResult{}, ErrInvalidCredentials
	}

	newHash := ""
	if needsRehash {
		newHash, err = hashPassword(in.Password.Reveal())
		if err != nil {
			return LoginResult{}, fmt.Errorf("rehash password: %w", err)
		}
	}

	session, err := s.newWebSession(now)
	if err != nil {
		return LoginResult{}, err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return LoginResult{}, fmt.Errorf("begin login transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := db.New(tx)
	if err := insertUserSession(ctx, queries, user.ID, now, session); err != nil {
		return LoginResult{}, err
	}
	if needsRehash {
		if err := queries.UpdateUserPasswordHash(ctx, db.UpdateUserPasswordHashParams{
			ID:           user.ID,
			PasswordHash: newHash,
		}); err != nil {
			return LoginResult{}, fmt.Errorf("update password hash: %w", err)
		}
	}
	userID := uuidString(user.ID)
	event := audit.UserLogin{Snapshot: audit.Snapshot{
		Outcome:    audit.OutcomeSuccess,
		Scope:      audit.Scope{Kind: audit.ScopeInstance},
		Actor:      audit.Actor{Kind: audit.ActorUser, ID: userID, Name: user.Email},
		Target:     audit.Target{ID: userID, Name: user.Email},
		RequestID:  request.RequestID,
		ClientIP:   request.ClientIP,
		UserAgent:  request.UserAgent,
		Credential: audit.CredentialWebSession,
	}}
	if err := s.audit.WriteChange(ctx, tx, event); err != nil {
		return LoginResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return LoginResult{}, fmt.Errorf("commit login transaction: %w", err)
	}
	return LoginResult{
		Token:     redact.New(session.token),
		ExpiresAt: session.expiresAt,
		MaxAge:    session.maxAge,
		User:      userFromRow(user.ID, user.Name, user.Email, user.IsInstanceAdmin),
	}, nil
}

// webSession is a newly generated web User Session token and its lifetime.
// token is the raw cookie value and must only reach the response cookie.
type webSession struct {
	token     string
	tokenHash [sha256.Size]byte
	expiresAt time.Time
	maxAge    int
}

// newWebSession generates 32 random bytes encoded for the cookie and computes
// the session's expiry and cookie Max-Age. It does not touch the database.
func (s *Service) newWebSession(now time.Time) (webSession, error) {
	rawToken := make([]byte, sessionTokenBytes)
	if _, err := rand.Read(rawToken); err != nil {
		return webSession{}, fmt.Errorf("generate session token: %w", err)
	}
	maxAge := math.MaxInt32
	if seconds := s.webSessionMaxTTL / time.Second; seconds < math.MaxInt32 {
		maxAge = int(seconds)
	}
	if maxAge < 1 {
		maxAge = 1
	}
	return webSession{
		token:     base64.RawURLEncoding.EncodeToString(rawToken),
		tokenHash: sha256.Sum256(rawToken),
		expiresAt: now.Add(s.webSessionMaxTTL),
		maxAge:    maxAge,
	}, nil
}

// insertUserSession stores one web User Session inside the caller's
// transaction. The raw token is never stored, only its SHA-256 hash.
func insertUserSession(ctx context.Context, queries *db.Queries, userID pgtype.UUID, now time.Time, session webSession) error {
	sessionID, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("generate session identifier: %w", err)
	}
	if err := queries.InsertUserSession(ctx, db.InsertUserSessionParams{
		ID:         pgtype.UUID{Bytes: sessionID, Valid: true},
		UserID:     userID,
		TokenHash:  session.tokenHash[:],
		ClientType: "web",
		CreatedAt:  pgtype.Timestamptz{Time: now, Valid: true},
		LastSeenAt: pgtype.Timestamptz{Time: now, Valid: true},
		ExpiresAt:  pgtype.Timestamptz{Time: session.expiresAt, Valid: true},
	}); err != nil {
		return fmt.Errorf("insert User Session: %w", err)
	}
	return nil
}

// sessionRefreshInterval bounds how often last_seen_at is written: at most
// once every 5 minutes, and at most half the idle TTL so continuous activity
// can keep a session alive even with the smallest allowed idle setting.
func (s *Service) sessionRefreshInterval() time.Duration {
	interval := lastSeenWriteInterval
	if half := s.webSessionIdleTTL / 2; half < interval {
		interval = half
	}
	if interval <= 0 {
		return time.Nanosecond
	}
	return interval
}

// Authenticate validates a web User Session token and returns its Session.
// A missing, malformed, unknown or expired token is ErrSessionInvalid. While
// the session is valid, last_seen_at is written at most every 5 minutes, and
// more often when the idle TTL is short enough that a 5-minute interval would
// let continuous activity expire.
func (s *Service) Authenticate(ctx context.Context, token string) (Session, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != sessionTokenBytes {
		return Session{}, ErrSessionInvalid
	}
	tokenHash := sha256.Sum256(raw)
	row, err := s.queries.GetUserSessionByTokenHash(ctx, tokenHash[:])
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrSessionInvalid
	}
	if err != nil {
		return Session{}, fmt.Errorf("read User Session: %w", err)
	}
	now := s.now().UTC()
	if !now.Before(row.ExpiresAt.Time) || !now.Before(row.LastSeenAt.Time.Add(s.webSessionIdleTTL)) {
		return Session{}, ErrSessionInvalid
	}
	refreshInterval := s.sessionRefreshInterval()
	if now.Sub(row.LastSeenAt.Time) >= refreshInterval {
		if _, err := s.queries.TouchUserSession(ctx, db.TouchUserSessionParams{
			ID:         row.ID,
			LastSeenAt: pgtype.Timestamptz{Time: now, Valid: true},
			Threshold:  pgtype.Timestamptz{Time: now.Add(-refreshInterval), Valid: true},
		}); err != nil {
			return Session{}, fmt.Errorf("update User Session activity: %w", err)
		}
	}
	return Session{
		ID:   uuidString(row.ID),
		User: userFromRow(row.UserID, row.Name, row.Email, row.IsInstanceAdmin),
	}, nil
}

// Logout ends the User Session and writes user.logout in the same transaction.
// If the Audit Event cannot be written the session is not deleted.
func (s *Service) Logout(ctx context.Context, in LogoutInput) error {
	if s.audit == nil {
		return errors.New("identity: logout requires an audit service")
	}
	sessionID, err := uuid.Parse(in.Session.ID)
	if err != nil {
		return ErrSessionInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin logout transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := db.New(tx)
	deleted, err := queries.DeleteUserSession(ctx, pgtype.UUID{Bytes: sessionID, Valid: true})
	if err != nil {
		return fmt.Errorf("delete User Session: %w", err)
	}
	if deleted == 0 {
		return ErrSessionInvalid
	}
	event := audit.UserLogout{Snapshot: audit.Snapshot{
		Outcome: audit.OutcomeSuccess,
		Scope:   audit.Scope{Kind: audit.ScopeInstance},
		Actor: audit.Actor{
			Kind: audit.ActorUser,
			ID:   in.Session.User.ID,
			Name: in.Session.User.Email,
		},
		RequestID:  in.RequestID,
		ClientIP:   in.ClientIP,
		UserAgent:  in.UserAgent,
		Credential: audit.CredentialWebSession,
	}}
	if err := s.audit.WriteChange(ctx, tx, event); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit logout transaction: %w", err)
	}
	return nil
}

// CleanupExpiredSessions deletes sessions past their absolute expiry or idle
// timeout. It is safe to run concurrently from every replica.
func (s *Service) CleanupExpiredSessions(ctx context.Context) (int64, error) {
	now := s.now().UTC()
	deleted, err := s.queries.DeleteExpiredUserSessions(ctx, db.DeleteExpiredUserSessionsParams{
		ExpiresAt:  pgtype.Timestamptz{Time: now, Valid: true},
		LastSeenAt: pgtype.Timestamptz{Time: now.Add(-s.webSessionIdleTTL), Valid: true},
	})
	if err != nil {
		return 0, fmt.Errorf("delete expired User Sessions: %w", err)
	}
	return deleted, nil
}

func userFromRow(id pgtype.UUID, name, email string, isInstanceAdmin bool) User {
	return User{
		ID:              uuidString(id),
		Name:            name,
		Email:           email,
		IsInstanceAdmin: isInstanceAdmin,
	}
}

func uuidString(id pgtype.UUID) string {
	if !id.Valid {
		return ""
	}
	return uuid.UUID(id.Bytes).String()
}
