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

// ErrInvalidOrganizationName reports a name outside the 1-64 character rule.
var ErrInvalidOrganizationName = errors.New("organization name must be 1 to 64 characters")

// ErrMembershipRolesRequired reports an attempt to add a Membership without
// any Role; every Membership holds one or more Roles (#24).
var ErrMembershipRolesRequired = errors.New("membership requires at least one role")

// ErrRoleNotFound reports a Role slug that does not exist in the Organization.
var ErrRoleNotFound = errors.New("organization role not found")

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

// ValidateOrganizationName reports whether name satisfies the 1-64 character
// rule.
func ValidateOrganizationName(name string) error {
	length := utf8.RuneCountInString(name)
	if length < minNameLength || length > maxNameLength {
		return ErrInvalidOrganizationName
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
