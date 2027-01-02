package identity

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/identity/internal/db"
	"github.com/Mirai3103/scytale/internal/redact"
	"github.com/Mirai3103/scytale/internal/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

const (
	minNameLength = 1
	maxNameLength = 64
	maxEmailLen   = 254
)

// Bootstrap input errors name the rule they enforce and never the value.
var (
	// ErrAlreadyInitialized reports that the Instance was already claimed.
	ErrAlreadyInitialized = errors.New("instance is already initialized")
	// ErrInvalidUserName reports a User name outside the 1-64 character rule.
	ErrInvalidUserName = errors.New("name must be 1 to 64 characters")
	// ErrUserNameBlank reports a User name made only of whitespace.
	ErrUserNameBlank = errors.New("name must not be blank")
	// ErrUserNameControlCharacter reports a User name containing a control
	// character.
	ErrUserNameControlCharacter = errors.New("name must not contain control characters")
	// ErrUserNameInvalidUTF8 reports a User name that is not valid UTF-8.
	ErrUserNameInvalidUTF8 = errors.New("name must be valid UTF-8")
	// ErrInvalidEmail reports an email that is not a usable address.
	ErrInvalidEmail = errors.New("email must be a valid email address")
	// ErrEmailInUse reports an email that already belongs to a User.
	ErrEmailInUse = errors.New("email is already in use")
)

// BootstrapInput is everything one Instance bootstrap needs. Password is a
// redacted value so formatting or logging the input never reveals it.
type BootstrapInput struct {
	Name             string
	Email            string
	Password         redact.Value
	OrganizationName string
	// Actor is recorded on the instance.bootstrapped and organization.created
	// Audit Events: Server Operator for the host command, Unauthenticated for
	// web setup.
	Actor audit.Actor
}

// BootstrapResult identifies what bootstrap created.
type BootstrapResult struct {
	UserID           string
	OrganizationID   string
	OrganizationSlug string
}

// ValidateUserName reports whether name is a valid User name: valid UTF-8, 1
// to 64 Unicode characters, no control characters and at least one
// non-whitespace character. Names are stored as given and never trimmed.
func ValidateUserName(name string) error {
	if !utf8.ValidString(name) {
		return ErrUserNameInvalidUTF8
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return ErrUserNameControlCharacter
		}
	}
	length := utf8.RuneCountInString(name)
	if length < minNameLength || length > maxNameLength {
		return ErrInvalidUserName
	}
	if strings.TrimSpace(name) == "" {
		return ErrUserNameBlank
	}
	return nil
}

// NormalizeEmail trims surrounding space, lowercases the address and checks
// that it is a usable email: 1-254 characters, no inner whitespace or control
// characters, and exactly one "@" with a non-empty local part and domain.
func NormalizeEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	if email == "" || len(email) > maxEmailLen || !utf8.ValidString(email) {
		return "", ErrInvalidEmail
	}
	for _, r := range email {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", ErrInvalidEmail
		}
	}
	local, domain, found := strings.Cut(email, "@")
	if !found || local == "" || domain == "" || strings.Contains(domain, "@") {
		return "", ErrInvalidEmail
	}
	return email, nil
}

// Bootstrap claims the Instance and creates the first Instance Admin User, the
// first Organization and the User's Membership with the built-in admin Role in
// one transaction, together with the instance.bootstrapped and
// organization.created Audit Events. The atomic Instance claim makes it work
// exactly once even when two attempts run together: the loser gets
// ErrAlreadyInitialized and nothing it wrote commits.
func (s *Service) Bootstrap(ctx context.Context, in BootstrapInput) (BootstrapResult, error) {
	if err := ValidateUserName(in.Name); err != nil {
		return BootstrapResult{}, err
	}
	email, err := NormalizeEmail(in.Email)
	if err != nil {
		return BootstrapResult{}, err
	}
	if err := ValidatePassword(in.Password.Reveal()); err != nil {
		return BootstrapResult{}, err
	}
	if err := tenancy.ValidateOrganizationName(in.OrganizationName); err != nil {
		return BootstrapResult{}, err
	}
	if s.audit == nil {
		return BootstrapResult{}, errors.New("identity: bootstrap requires an audit service")
	}
	if s.tenancy == nil {
		return BootstrapResult{}, errors.New("identity: bootstrap requires a tenancy service")
	}

	// Hash outside the transaction so the expensive derivation never holds a
	// database lock.
	passwordHash, err := hashPassword(in.Password.Reveal())
	if err != nil {
		return BootstrapResult{}, err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("begin bootstrap transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := db.New(tx)

	claim, err := queries.ClaimInstance(ctx)
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("claim Instance: %w", err)
	}
	switch {
	case !claim.InstanceExists:
		return BootstrapResult{}, ErrInstanceStateMissing
	case !claim.Claimed:
		return BootstrapResult{}, ErrAlreadyInitialized
	}

	userID, err := uuid.NewV7()
	if err != nil {
		return BootstrapResult{}, fmt.Errorf("generate User identifier: %w", err)
	}
	userUUID := pgtype.UUID{Bytes: userID, Valid: true}
	if err := queries.InsertUser(ctx, db.InsertUserParams{
		ID:              userUUID,
		Email:           email,
		Name:            in.Name,
		PasswordHash:    passwordHash,
		IsInstanceAdmin: true,
	}); err != nil {
		if isUniqueViolation(err, "users_email_unique") {
			return BootstrapResult{}, ErrEmailInUse
		}
		return BootstrapResult{}, fmt.Errorf("insert User: %w", err)
	}

	org, err := s.tenancy.CreateOrganization(ctx, tx, tenancy.CreateOrganizationInput{
		Name:  in.OrganizationName,
		Actor: in.Actor,
	})
	if err != nil {
		return BootstrapResult{}, err
	}
	if _, err := s.tenancy.CreateMembership(ctx, tx, tenancy.CreateMembershipInput{
		OrganizationID: org.ID,
		UserID:         userID.String(),
		RoleSlugs:      []string{tenancy.RoleAdmin},
	}); err != nil {
		return BootstrapResult{}, err
	}

	event := audit.InstanceBootstrapped{
		Snapshot: audit.Snapshot{
			Outcome: audit.OutcomeSuccess,
			Scope:   audit.Scope{Kind: audit.ScopeInstance},
			Actor:   in.Actor,
		},
	}
	if err := s.audit.WriteChange(ctx, tx, event); err != nil {
		return BootstrapResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return BootstrapResult{}, fmt.Errorf("commit bootstrap transaction: %w", err)
	}
	return BootstrapResult{
		UserID:           userID.String(),
		OrganizationID:   org.ID,
		OrganizationSlug: org.Slug,
	}, nil
}

func isUniqueViolation(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == constraint
}
