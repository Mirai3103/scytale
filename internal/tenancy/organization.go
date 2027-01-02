package tenancy

import (
	"context"
	"errors"
	"fmt"

	"github.com/Mirai3103/scytale/internal/audit"
	"github.com/Mirai3103/scytale/internal/authz"
	"github.com/Mirai3103/scytale/internal/tenancy/internal/db"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// Organization identifies one created Organization.
type Organization struct {
	ID   string
	Slug string
	Name string
}

// CreateOrganizationInput describes one Organization to create.
type CreateOrganizationInput struct {
	Name  string
	Actor audit.Actor
	// Request metadata recorded on the organization.created Audit Event. The
	// host command leaves these empty; web setup fills them from the request.
	RequestID string
	ClientIP  string
	UserAgent string
}

// CreateOrganization inserts the Organization and its built-in Roles inside tx
// and writes organization.created with the given Audit Actor. The caller owns
// the transaction; any failure leaves nothing committed.
func (s *Service) CreateOrganization(ctx context.Context, tx pgx.Tx, in CreateOrganizationInput) (Organization, error) {
	if tx == nil {
		return Organization{}, errors.New("tenancy: CreateOrganization requires a transaction")
	}
	if s.audit == nil {
		return Organization{}, errors.New("tenancy: CreateOrganization requires an audit service")
	}
	if err := ValidateOrganizationName(in.Name); err != nil {
		return Organization{}, err
	}
	queries := db.New(tx)
	orgID, err := uuid.NewV7()
	if err != nil {
		return Organization{}, fmt.Errorf("generate organization identifier: %w", err)
	}
	slug := DeriveSlug(in.Name)
	if err := queries.InsertOrganization(ctx, db.InsertOrganizationParams{
		ID:   pgtype.UUID{Bytes: orgID, Valid: true},
		Slug: slug,
		Name: in.Name,
	}); err != nil {
		if isUniqueViolation(err, "organizations_slug_unique") {
			return Organization{}, ErrSlugInUse
		}
		return Organization{}, fmt.Errorf("insert organization: %w", err)
	}
	for _, role := range builtInRoles {
		roleID, err := uuid.NewV7()
		if err != nil {
			return Organization{}, fmt.Errorf("generate organization role identifier: %w", err)
		}
		if err := queries.InsertOrganizationRole(ctx, db.InsertOrganizationRoleParams{
			ID:             pgtype.UUID{Bytes: roleID, Valid: true},
			OrganizationID: pgtype.UUID{Bytes: orgID, Valid: true},
			Slug:           role.slug,
			Name:           role.name,
			BuiltIn:        true,
		}); err != nil {
			return Organization{}, fmt.Errorf("insert built-in organization role: %w", err)
		}
	}
	event := audit.OrganizationCreated{
		Snapshot: audit.Snapshot{
			Outcome:   audit.OutcomeSuccess,
			Scope:     audit.Scope{Kind: audit.ScopeInstance},
			Actor:     in.Actor,
			Target:    audit.Target{ID: orgID.String(), Name: in.Name},
			RequestID: in.RequestID,
			ClientIP:  in.ClientIP,
			UserAgent: in.UserAgent,
		},
		Slug: slug,
	}
	if err := s.audit.WriteChange(ctx, tx, event); err != nil {
		return Organization{}, err
	}
	return Organization{ID: orgID.String(), Slug: slug, Name: in.Name}, nil
}

// CreateMembershipInput describes one Organization Membership to create.
type CreateMembershipInput struct {
	OrganizationID string
	UserID         string
	RoleSlugs      []string
}

// CreateMembership creates a Membership for UserID in OrganizationID and links
// each RoleSlugs Role of that Organization inside tx. A Membership holds one or
// more Roles; every Role must belong to the same Organization (the composite
// foreign keys enforce this in PostgreSQL). It returns the Membership ID.
func (s *Service) CreateMembership(ctx context.Context, tx pgx.Tx, in CreateMembershipInput) (string, error) {
	if tx == nil {
		return "", errors.New("tenancy: CreateMembership requires a transaction")
	}
	if len(in.RoleSlugs) == 0 {
		return "", ErrMembershipRolesRequired
	}
	orgID, err := uuid.Parse(in.OrganizationID)
	if err != nil {
		return "", errors.New("organization ID must be a UUID")
	}
	userID, err := uuid.Parse(in.UserID)
	if err != nil {
		return "", errors.New("user ID must be a UUID")
	}
	queries := db.New(tx)
	roleIDs := make([]pgtype.UUID, 0, len(in.RoleSlugs))
	seen := make(map[pgtype.UUID]struct{}, len(in.RoleSlugs))
	for _, slug := range in.RoleSlugs {
		roleID, err := queries.GetOrganizationRoleBySlug(ctx, db.GetOrganizationRoleBySlugParams{
			OrganizationID: pgtype.UUID{Bytes: orgID, Valid: true},
			Slug:           slug,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return "", ErrRoleNotFound
			}
			return "", fmt.Errorf("read organization role: %w", err)
		}
		// Role slugs match case-insensitively, so deduplicate by the resolved
		// Role ID: "admin" and "ADMIN" name the same Role and must create one
		// link instead of colliding on the primary key.
		if _, duplicate := seen[roleID]; duplicate {
			continue
		}
		seen[roleID] = struct{}{}
		roleIDs = append(roleIDs, roleID)
	}
	membershipID, err := uuid.NewV7()
	if err != nil {
		return "", fmt.Errorf("generate membership identifier: %w", err)
	}
	membershipUUID := pgtype.UUID{Bytes: membershipID, Valid: true}
	if err := queries.InsertOrganizationMembership(ctx, db.InsertOrganizationMembershipParams{
		ID:             membershipUUID,
		OrganizationID: pgtype.UUID{Bytes: orgID, Valid: true},
		UserID:         pgtype.UUID{Bytes: userID, Valid: true},
	}); err != nil {
		return "", fmt.Errorf("insert organization membership: %w", err)
	}
	for _, roleID := range roleIDs {
		if err := queries.InsertOrganizationMembershipRole(ctx, db.InsertOrganizationMembershipRoleParams{
			OrganizationID: pgtype.UUID{Bytes: orgID, Valid: true},
			MembershipID:   membershipUUID,
			RoleID:         roleID,
		}); err != nil {
			return "", fmt.Errorf("link membership role: %w", err)
		}
	}
	return membershipID.String(), nil
}

// ListOrganizations returns every Organization where the Principal holds an
// Organization Membership, ordered by slug. The list is complete (not
// paginated) and empty when the Principal belongs to no Organization. Only a
// User Principal is supported until Machine Identity authentication arrives in
// milestone 3; every other Kind fails closed.
func (s *Service) ListOrganizations(ctx context.Context, principal authz.Principal) ([]Organization, error) {
	userID, err := organizationReadUserID(principal)
	if err != nil {
		return nil, err
	}
	rows, err := db.New(s.pool).ListUserOrganizations(ctx, pgtype.UUID{Bytes: userID, Valid: true})
	if err != nil {
		return nil, fmt.Errorf("list organizations for principal: %w", err)
	}
	organizations := make([]Organization, 0, len(rows))
	for _, row := range rows {
		organizations = append(organizations, organizationFromRow(row.ID, row.Slug, row.Name))
	}
	return organizations, nil
}

// GetOrganization returns one Organization only when the Principal holds an
// Organization Membership in it. A missing Organization and a foreign one both
// return ErrOrganizationNotFound. Only a User Principal is supported until
// Machine Identity authentication arrives in milestone 3; every other Kind
// fails closed.
func (s *Service) GetOrganization(ctx context.Context, principal authz.Principal, organizationID string) (Organization, error) {
	userID, err := organizationReadUserID(principal)
	if err != nil {
		return Organization{}, err
	}
	orgID, err := uuid.Parse(organizationID)
	if err != nil || orgID.String() != organizationID {
		return Organization{}, ErrInvalidOrganizationID
	}
	row, err := db.New(s.pool).GetUserOrganization(ctx, db.GetUserOrganizationParams{
		ID:     pgtype.UUID{Bytes: orgID, Valid: true},
		UserID: pgtype.UUID{Bytes: userID, Valid: true},
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Organization{}, ErrOrganizationNotFound
		}
		return Organization{}, fmt.Errorf("read organization for principal: %w", err)
	}
	return organizationFromRow(row.ID, row.Slug, row.Name), nil
}

// organizationReadUserID authorizes an Organization read for the Principal and
// returns the User ID the query scopes by. It fails closed for every Principal
// kind other than a User.
func organizationReadUserID(principal authz.Principal) (uuid.UUID, error) {
	if principal.Kind != authz.KindUser {
		return uuid.Nil, ErrUnsupportedPrincipal
	}
	id, err := uuid.Parse(principal.ID)
	if err != nil {
		return uuid.Nil, errors.New("user ID must be a UUID")
	}
	return id, nil
}

func organizationFromRow(id pgtype.UUID, slug, name string) Organization {
	organization := Organization{Slug: slug, Name: name}
	if id.Valid {
		organization.ID = uuid.UUID(id.Bytes).String()
	}
	return organization
}

func isUniqueViolation(err error, constraint string) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == constraint
}
