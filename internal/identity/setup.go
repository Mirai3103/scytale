package identity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/redact"
)

// ErrBootstrapTokenInvalid reports a missing or wrong bootstrap token for
// browser setup. It never says whether a token is configured.
var ErrBootstrapTokenInvalid = errors.New("bootstrap token is invalid")

// SetupInput is one browser setup submission. Password and BootstrapToken are
// redacted values so formatting or logging the input never reveals them.
type SetupInput struct {
	Name             string
	Email            string
	Password         redact.Value
	OrganizationName string
	BootstrapToken   redact.Value
	RequestInfo
}

// SetupResult identifies what web setup created and carries the new web User
// Session token for the cookie. Token is redacted so formatting or logging the
// result never reveals it, and it is never serialized into a response body.
type SetupResult struct {
	BootstrapResult
	User      User
	Token     redact.Value
	ExpiresAt time.Time
	MaxAge    int
}

// Setup claims a fresh Instance from the browser. It checks whether the
// Instance is already claimed before checking the bootstrap token, so an
// initialized Instance always answers ErrAlreadyInitialized. When a token is
// required and the submitted token is missing or wrong it records an
// instance.bootstrapped failure (Audit Actor Unauthenticated, reason bad_token)
// separately and returns ErrBootstrapTokenInvalid; the token itself is never
// recorded. Success uses the same transaction as Bootstrap, creates the web
// User Session there too, and records both success Audit Events with the
// Unauthenticated Audit Actor.
func (s *Service) Setup(ctx context.Context, in SetupInput) (SetupResult, error) {
	if s.audit == nil {
		return SetupResult{}, errors.New("identity: setup requires an audit service")
	}
	if s.tenancy == nil {
		return SetupResult{}, errors.New("identity: setup requires a tenancy service")
	}
	initialized, err := s.Initialized(ctx)
	if err != nil {
		return SetupResult{}, err
	}
	if initialized {
		return SetupResult{}, ErrAlreadyInitialized
	}
	if s.bootstrapTokenRequired && !s.verifyBootstrapToken(in.BootstrapToken.Reveal()) {
		event := audit.InstanceBootstrapped{
			Snapshot: audit.Snapshot{
				Outcome:   audit.OutcomeFailure,
				Scope:     audit.Scope{Kind: audit.ScopeInstance},
				Actor:     audit.Actor{Kind: audit.ActorUnauthenticated},
				RequestID: in.RequestID,
				ClientIP:  in.ClientIP,
				UserAgent: in.UserAgent,
			},
			FailureReason: audit.FailureBadToken,
		}
		// Failure Audit Events are written separately and must never turn a
		// refused setup into a different response.
		_ = s.audit.WriteFailure(ctx, event)
		return SetupResult{}, ErrBootstrapTokenInvalid
	}
	outcome, err := s.bootstrap(ctx, BootstrapInput{
		Name:             in.Name,
		Email:            in.Email,
		Password:         in.Password,
		OrganizationName: in.OrganizationName,
		Actor:            audit.Actor{Kind: audit.ActorUnauthenticated},
		RequestInfo:      in.RequestInfo,
	}, true)
	if err != nil {
		return SetupResult{}, err
	}
	return SetupResult{
		BootstrapResult: outcome.result,
		User:            outcome.user,
		Token:           redact.New(outcome.session.token),
		ExpiresAt:       outcome.session.expiresAt,
		MaxAge:          outcome.session.maxAge,
	}, nil
}

// verifyBootstrapToken compares the SHA-256 digests of the configured and
// submitted tokens in constant time. Hashing first makes the comparison
// independent of the submitted length, and a missing configured token never
// matches.
func (s *Service) verifyBootstrapToken(provided string) bool {
	digest := sha256.Sum256([]byte(provided))
	matched := subtle.ConstantTimeCompare(digest[:], s.bootstrapTokenHash[:]) == 1
	return matched && s.bootstrapTokenConfigured
}
