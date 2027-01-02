// Package tenancy owns Organizations, Organization Memberships and their Roles.
//
// It exposes only what Instance bootstrap and later "my Organizations" reads
// need. Cross-module writes take a pgx.Tx from the caller so an Organization,
// its Membership and the Audit Event commit or roll back together. The module
// writes organization.created inside the caller's transaction (ADR-0008) and
// imports the audit module for that; it imports no other domain module
// (ADR-0006). Its SQL lives in the sqlc-generated nested package
// internal/tenancy/internal/db.
package tenancy

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Built-in Organization Role slugs (#24). They are created with every
// Organization, are immutable, and cannot be shadowed by a custom Role.
const (
	RoleAdmin    = "admin"
	RoleMember   = "member"
	RoleNoAccess = "no-access"
)

// Organization and Role name bounds (#21, #35).
const (
	minNameLength = 1
	maxNameLength = 64
)

// Organization name errors name the rule the name broke and never echo the
// submitted value.
var (
	// ErrInvalidOrganizationName reports a name outside the 1-64 character rule.
	ErrInvalidOrganizationName = errors.New("organization name must be 1 to 64 characters")
	// ErrOrganizationNameBlank reports a name made only of whitespace.
	ErrOrganizationNameBlank = errors.New("organization name must not be blank")
	// ErrOrganizationNameControlCharacter reports a name containing a control
	// character.
	ErrOrganizationNameControlCharacter = errors.New("organization name must not contain control characters")
	// ErrOrganizationNameInvalidUTF8 reports a name that is not valid UTF-8.
	ErrOrganizationNameInvalidUTF8 = errors.New("organization name must be valid UTF-8")
)

// ErrMembershipRolesRequired reports an attempt to add a Membership without
// any Role; every Membership holds one or more Roles (#24).
var ErrMembershipRolesRequired = errors.New("membership requires at least one role")

// ErrRoleNotFound reports a Role slug that does not exist in the Organization.
var ErrRoleNotFound = errors.New("organization role not found")

// ErrSlugInUse reports that the Organization slug derived from the name is
// already taken by another Organization in the Instance.
var ErrSlugInUse = errors.New("organization slug is already in use")

// ErrOrganizationNotFound reports that the Organization does not exist or the
// Principal holds no Organization Membership in it. Both cases return the same
// error so a Principal cannot tell them apart.
var ErrOrganizationNotFound = errors.New("organization not found")

// ErrInvalidOrganizationID reports a malformed or non-canonical Organization
// ID. The error never echoes the submitted value.
var ErrInvalidOrganizationID = errors.New("organization ID must be a canonical lowercase UUID")

// ErrUnsupportedPrincipal reports a Principal kind that a tenancy operation
// does not authorize yet. It fails closed until Machine Identities arrive in
// milestone 3.
var ErrUnsupportedPrincipal = errors.New("principal kind is not supported")

// Options configures a Service. Audit is required: every Organization creation
// writes organization.created in the caller's transaction.
type Options struct {
	Audit *audit.Service
}

// Service is the public interface of the tenancy module.
type Service struct {
	pool  *pgxpool.Pool
	audit *audit.Service
}

// New returns a Service backed by pool.
func New(pool *pgxpool.Pool, opts Options) *Service {
	return &Service{pool: pool, audit: opts.Audit}
}

// ValidateOrganizationName reports whether name is a valid Organization name:
// valid UTF-8, 1 to 64 Unicode characters, no control characters and at least
// one non-whitespace character. Names are stored as given and never trimmed.
func ValidateOrganizationName(name string) error {
	if !utf8.ValidString(name) {
		return ErrOrganizationNameInvalidUTF8
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return ErrOrganizationNameControlCharacter
		}
	}
	length := utf8.RuneCountInString(name)
	if length < minNameLength || length > maxNameLength {
		return ErrInvalidOrganizationName
	}
	if strings.TrimSpace(name) == "" {
		return ErrOrganizationNameBlank
	}
	return nil
}

// builtInRole is one built-in Organization Role seeded with a new Organization.
type builtInRole struct {
	slug string
	name string
}

var builtInRoles = []builtInRole{
	{slug: RoleAdmin, name: "Admin"},
	{slug: RoleMember, name: "Member"},
	{slug: RoleNoAccess, name: "No access"},
}
